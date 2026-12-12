import * as fs from 'node:fs';
import * as path from 'node:path';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { createGunzip, crc32 } from 'node:zlib';
import { fileURLToPath } from 'node:url';
import { setTimeout as wait } from 'node:timers/promises';
import { pipeline } from 'node:stream/promises';

const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const harness = path.join(project, 'compat/stock-liblp-geometry-audit');
const MiB = 1024 ** 2, GiB = 1024 ** 3;
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const uint = n => Number.isSafeInteger(n) && n >= 0;
export const STOCK_SOURCE = Object.freeze({
  filename: 'vayu_global_images_V12.0.6.0.RJUMIXM_20210416.0000.00_11.0_global_b91dae13bb.tgz',
  url: 'https://cdnorg.d.miui.com/V12.0.6.0.RJUMIXM/vayu_global_images_V12.0.6.0.RJUMIXM_20210416.0000.00_11.0_global_b91dae13bb.tgz',
  bytes: 4886405744, md5: 'b91dae13bb4cebbfd04b25a38a80556f', sha256: null,
  catalog: 'https://xmfirmwareupdater.com/miui/vayu/stable/V12.0.6.0.RJUMIXM/',
  catalogObserved: '2026-12-08', version: 'V12.0.6.0.RJUMIXM',
});
export const STOCK_LIMITS = Object.freeze({
  archiveBytes: STOCK_SOURCE.bytes, tarBytes: 32 * GiB, memberBytes: 16 * GiB,
  extractedBytes: 32 * GiB, normalizedBytes: 16 * GiB, members: 4096, nameBytes: 512,
  extensionBytes: 16 * 1024, inventoryBytes: 4 * MiB, trailingTarBytes: MiB,
  metadataBytes: 16 * MiB, metadataMaxBytes: MiB, metadataSlots: 8,
  reallocationCopies: 32, reallocationBytes: 16 * MiB,
  candidates: 4, sparseChunks: 100000, nativeOutputBytes: 8 * MiB,
  logBytes: 8 * MiB, evidenceBytes: 96 * MiB, reportBytes: 256 * 1024,
  diskMarginBytes: 2 * GiB,
});
export const STOCK_TRANSFER = Object.freeze({ rangeBytes: 16 * MiB, attemptsPerRange: 3, retries: 32,
  requests: 2048, wholeMs: 150 * 60 * 1000, requestMs: 3 * 60 * 1000,
  headersMs: 30000, idleMs: 60000, cleanupMs: 1000, retryDelayMs: 1000 });
export const STOCK_PINS = Object.freeze(JSON.parse(fs.readFileSync(path.join(harness, 'pins.json'))));
// Exact remove/add/resize order from the reviewed AVB-complete candidate plan.
// These are numeric inputs only; this audit never reads the logical payloads.
export const STOCK_REALLOCATION = Object.freeze({ group: 'qti_dynamic_partitions', groupMaximumBytes: '9122611200',
  totalPartitionBytes: '7488376832', partitions: Object.freeze([
    { name: 'system', bytes: '4464414720' }, { name: 'vendor', bytes: '1610612736' },
    { name: 'product', bytes: '1225023488' }, { name: 'odm', bytes: '1179648' },
    { name: 'system_ext', bytes: '187146240' },
  ].map(Object.freeze)) });
export const STOCK_CLOSED_GATES = Object.freeze({
  stockMetadataGeometryKnown: false, hardwareGeometryValidated: false, liblpGeometryValidated: false,
  finalAllocation: false, finalPartitionAllocationValidated: false, readyToPackage: false,
  readyToFlash: false, deviceBootTested: false, phonePartitionsRead: false,
  phonePartitionsWritten: false, selectedRecoveryOtaGeometryLinked: false,
  avbReady: false, selinuxValidated: false, binderValidated: false, vintfValidated: false,
  firstStageValidated: false, plaintextPermissiveBootValidated: false,
});
export const OTA_COMPONENTS = Object.freeze({
  'boot.img': { otaMember: 'boot.img', bytes: 134217728, sha256: 'ca5e7e89cdb931cad85cc6d7e1fee4cd488f0ccd75e1c029d959b203750ecdd7' },
  'dtbo.img': { otaMember: 'firmware-update/dtbo.img', bytes: 33554432, sha256: 'ce17e7c5170b50936760ec38fc8237b30e84426400c5ce379fe24160cfb3b8e2' },
  'vbmeta.img': { otaMember: 'firmware-update/vbmeta.img', bytes: 4096, sha256: '31b2bb821cfcd6801a97d9ac7df1edc44afa1883e20e5bae8316ae09026c3456' },
  'vbmeta_system.img': { otaMember: 'firmware-update/vbmeta_system.img', bytes: 4096, sha256: '1e46ba094c0dc76ca935fbd51707f730671237189852bc1c2e25dd96bca5b7ba' },
});

export function requireStockRunner(env = process.env, platform = process.platform, arch = process.arch) {
  if (platform !== 'linux' || arch !== 'x64' || env.GITHUB_ACTIONS !== 'true'
    || env.RUNNER_OS !== 'Linux' || env.RUNNER_ENVIRONMENT !== 'github-hosted'
    || env.GITHUB_REPOSITORY !== 'lyanteo/vayu-miui-a10'
    || !/^[1-9][0-9]*$/.test(env.GITHUB_RUN_ID ?? '') || !/^[1-9][0-9]*$/.test(env.GITHUB_RUN_ATTEMPT ?? '')
    || !/^[a-f0-9]{40}$/.test(env.GITHUB_SHA ?? '') || env.GITHUB_WORKSPACE !== project
    || !path.isAbsolute(env.RUNNER_TEMP ?? '') || path.normalize(env.RUNNER_TEMP) !== env.RUNNER_TEMP) {
    throw new Error('Exact repository and GitHub-hosted x86_64 Linux runner required before outputs, downloads or native tools');
  }
  const expected = env.STOCK_LIBLP_ARCHIVE_SHA256 ?? '';
  if (expected && !/^[a-f0-9]{64}$/.test(expected)) throw new Error('Optional reviewed archive SHA-256 must be lowercase hex');
}
function canonical(directory) {
  if (fs.realpathSync(directory) !== directory || !fs.lstatSync(directory).isDirectory()) throw new Error('Canonical ordinary directory required');
  return directory;
}
function ordinary(fd, maximum = STOCK_LIMITS.memberBytes) {
  const st = fs.fstatSync(fd);
  if (!st.isFile() || st.nlink !== 1 || !uint(st.size) || st.size > maximum) throw new Error('Bounded independent ordinary file required');
  return st;
}
function readOnly(filename, maximum) {
  const fd = fs.openSync(filename, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
  try { ordinary(fd, maximum); return fd; } catch (error) { fs.closeSync(fd); throw error; }
}
function exclusive(filename) {
  const fd = fs.openSync(filename, fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW | fs.constants.O_WRONLY, 0o600);
  ordinary(fd); return fd;
}
function put(fd, bytes) {
  for (let at = 0; at < bytes.length;) {
    const n = fs.writeSync(fd, bytes, at, bytes.length - at);
    if (n <= 0) throw new Error('Ordinary-file short write');
    at += n;
  }
}
function write(filename, bytes, maximum = STOCK_LIMITS.evidenceBytes) {
  if (Buffer.byteLength(bytes) > maximum) throw new Error('Bounded output required');
  if (path.basename(path.dirname(filename)) === 'evidence') {
    const retained = fs.readdirSync(path.dirname(filename)).reduce((n, name) => n + fs.lstatSync(path.join(path.dirname(filename), name)).size, 0);
    if (retained + Buffer.byteLength(bytes) > STOCK_LIMITS.evidenceBytes) throw new Error('Resource blocker: aggregate evidence output ceiling exceeded');
  }
  const fd = exclusive(filename);
  try { put(fd, bytes); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
}
function diskSpace(root, requested) {
  const st = fs.statfsSync(root, { bigint: true });
  if (st.bavail * st.bsize < BigInt(requested + STOCK_LIMITS.diskMarginBytes)) throw new Error('Resource blocker: insufficient runner disk space for next bounded stage plus margin');
}
export function validateDownloadHeaders(response, source = STOCK_SOURCE, head = false) {
  if (response.status !== 200 || response.headers.get('content-length') !== String(source.bytes)
    || response.headers.has('content-range')
    || ![null, 'identity'].includes(response.headers.get('content-encoding')) || !head && !response.body) {
    throw new Error('Exact complete HTTP 200 archive length, identity encoding and body required');
  }
}
function transferError(code, message, retryable = false) {
  return Object.assign(new Error(message), { code, retryable, stockTransferError: true });
}
function errorDetails(error) {
  const causes = [], seen = new Set();
  for (let current = error; current && causes.length < 6 && !seen.has(current); current = current.cause) {
    seen.add(current); causes.push({ name: String(current.name ?? 'Error').slice(0, 60),
      code: typeof current.code === 'string' ? current.code.slice(0, 80) : null,
      message: String(current.message ?? current).slice(0, 200) });
  }
  return { code: error?.code, message: String(error?.message ?? error).slice(0, 300), ...(causes.length ? { causes } : {}) };
}
function transportError(error) {
  if (error?.stockTransferError) return error;
  const details = errorDetails(error), codes = (details.causes ?? []).map(c => c.code).filter(Boolean);
  const transient = new Set(['ECONNRESET', 'ECONNREFUSED', 'ETIMEDOUT', 'EAI_AGAIN', 'EPIPE', 'ENETUNREACH', 'EHOSTUNREACH',
    'UND_ERR_CONNECT_TIMEOUT', 'UND_ERR_HEADERS_TIMEOUT', 'UND_ERR_BODY_TIMEOUT', 'UND_ERR_SOCKET']);
  const permanent = codes.some(code => /CERT|TLS|SSL|ERR_OSSL/.test(code));
  return Object.assign(transferError(permanent ? 'TRANSPORT_PERMANENT' : codes.some(code => transient.has(code))
    ? 'TRANSPORT_TRANSIENT' : 'TRANSPORT_UNCLASSIFIED', details.message, !permanent && codes.some(code => transient.has(code))),
  { cause: error });
}
function httpDate(value) {
  return /^(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun), \d{2} (?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) \d{4} \d{2}:\d{2}:\d{2} GMT$/.test(value)
    && Number.isFinite(Date.parse(value)) && new Date(value).toUTCString() === value;
}
function transferBudget(policy, now) {
  const started = now(), deadline = started + policy.wholeMs;
  const earliest = (...limits) => [{ at: deadline, code: 'WHOLE_BUDGET' }, ...limits.filter(Boolean)].reduce((a, b) => b.at < a.at ? b : a);
  const expired = limit => transferError(limit.code, `Archive transfer ${limit.code.toLowerCase()} expired`,
    ['HEADERS_TIMEOUT', 'IDLE_TIMEOUT', 'REQUEST_TIMEOUT'].includes(limit.code));
  return { started, deadline, earliest, expired,
    check(...limits) { const limit = earliest(...limits); if (now() >= limit.at) throw expired(limit); } };
}
export function validateRangeHeaders(response, start, end, source, validator) {
  if (response.status !== 206 || response.headers.get('content-range') !== `bytes ${start}-${end}/${source.bytes}`
    || response.headers.get('content-length') !== String(end - start + 1)
    || ![null, 'identity'].includes(response.headers.get('content-encoding')) || !response.body) {
    throw transferError('RANGE_HEADERS', 'Exact HTTP 206 range, total, length, identity encoding and body required; whole-200 fallback is forbidden');
  }
  if (response.headers.get('etag') !== validator.etag
    || validator.lastModified && response.headers.get('last-modified') !== validator.lastModified) {
    throw transferError('IDENTITY_CHANGED', 'Archive response validator changed or disappeared');
  }
}
export function validateArchiveIdentity(identity, reviewedSha256 = '', source = STOCK_SOURCE) {
  if (identity.bytes !== source.bytes || identity.md5 !== source.md5 || !/^[a-f0-9]{64}$/.test(identity.sha256 ?? '')
    || reviewedSha256 && identity.sha256 !== reviewedSha256) throw new Error('Complete archive byte count, published MD5 or reviewed SHA-256 differs');
  return identity;
}
async function hashFile(filename, maximum = STOCK_LIMITS.memberBytes, withCrc32 = false) {
  const fd = readOnly(filename, maximum), before = ordinary(fd, maximum);
  const md5 = createHash('md5'), hash = createHash('sha256'); let bytes = 0, crc = 0;
  try {
    for await (const chunk of fs.createReadStream('', { fd, autoClose: false, highWaterMark: MiB })) {
      bytes += chunk.length; if (bytes > maximum) throw new Error('Input grew beyond bound');
      md5.update(chunk); hash.update(chunk);
      if (withCrc32) crc = crc32(chunk, crc);
    }
    const after = ordinary(fd, maximum);
    if (bytes !== before.size || before.size !== after.size || before.mtimeMs !== after.mtimeMs) throw new Error('Input changed while hashing');
    return { bytes, md5: md5.digest('hex'), sha256: hash.digest('hex'), ...(withCrc32 ? { crc32: crc } : {}) };
  } finally { fs.closeSync(fd); }
}
// The guarded downloader supplies the fixed source and ordinary-file sink.
// Tests supply small invented sources and request/sink functions explicitly;
// there is no CLI option for arbitrary URLs, input reuse or a local download.
export async function transferArchiveRanges(source, reviewedSha256, sink, { request, summary, records,
  policy = STOCK_TRANSFER, now = () => performance.now(), pause = wait, progress = () => {},
  timers = { setTimeout, clearTimeout }, hashFactory = createHash, budget = transferBudget(policy, now) }) {
  const { started, deadline } = budget, md5 = hashFactory('md5'), hash = hashFactory('sha256');
  Object.assign(summary, { schema: 1, strategy: 'exact-http-ranges', status: 'transferring', phase: 'headers',
    expectedBytes: source.bytes, policy, requests: 0, redirects: 0, retries: 0, rangesCompleted: 0,
    receivedBytes: 0, committedBytes: 0, discardedBytes: 0, elapsedMs: 0, errors: {}, observedCompleteIdentity: null,
    authenticated: false, partialFileTrusted: false, cleanupFailures: 0, expectedCleanupRejections: 0 });
  const elapsed = () => Math.max(0, Math.round(now() - started));
  const emit = event => { summary.elapsedMs = elapsed(); progress({ event, phase: summary.phase, elapsedMs: summary.elapsedMs,
    requests: summary.requests, retries: summary.retries, receivedBytes: summary.receivedBytes, committedBytes: summary.committedBytes }); };
  const bounded = (operation, controller, limits, cleanup = false) => new Promise((resolve, reject) => {
    const limit = budget.earliest(...limits), remaining = limit.at - now();
    if (remaining <= 0 && !cleanup) { const error = budget.expired(limit); controller.abort(error); reject(error); return; }
    const timer = timers.setTimeout(() => { const error = budget.expired(limit); controller.abort(error); reject(error); }, Math.max(0, remaining));
    Promise.resolve().then(operation).then(value => {
      timers.clearTimeout(timer);
      try { if (!cleanup) budget.check(limit); resolve(value); } catch (error) { reject(error); }
    }, error => { timers.clearTimeout(timer); reject(error); });
  });
  const countError = (error, row) => {
    const detail = errorDetails(error); summary.errors[error.code] = (summary.errors[error.code] ?? 0) + 1;
    summary.lastError = { phase: row?.phase ?? summary.phase, ...detail };
    if (row) row.error = detail;
  };
  const cancel = async (response, reader, controller, row, attemptLimit, primary, readError) => {
    if (row?.cleanup) { controller.abort(); return; }
    if (!response?.body) { controller.abort(); if (row) row.cleanup = { status: 'not-needed' }; return; }
    const abortedBefore = controller.signal.aborted, reason = controller.signal.reason;
    try {
      await bounded(() => reader ? reader.cancel() : response.body.cancel(), new AbortController(),
        [attemptLimit, { at: now() + policy.cleanupMs, code: 'CLEANUP_TIMEOUT' }], true);
      if (row) row.cleanup = { status: 'confirmed', elapsedMs: elapsed() };
    } catch (error) {
      const expected = readError !== undefined && error === readError || abortedBefore && (error === reason
        || error?.name === 'AbortError' && primary?.stockTransferError && /TIMEOUT|WHOLE_BUDGET/.test(primary.code));
      if (expected) {
        summary.expectedCleanupRejections++;
        if (row) row.cleanup = { status: 'expected-stream-rejection', ...errorDetails(error) };
      } else {
        summary.cleanupFailures++;
        const failure = Object.assign(transferError('CLEANUP_FAILED', 'Archive request cancellation was not confirmed'), { cause: error });
        if (row) row.cleanup = { status: 'unconfirmed', ...errorDetails(failure) };
        countError(failure);
        controller.abort(); throw failure;
      }
    } finally { controller.abort(); }
  };
  const headers = response => Object.fromEntries(['content-length', 'content-range', 'content-encoding', 'accept-ranges', 'etag', 'last-modified', 'retry-after']
    .map(name => [name, response.headers.get(name)]).filter(([, value]) => value !== null).map(([name, value]) => [name, value.slice(0, 200)]));
  const one = async (start, end, validator, attempt) => {
    const method = start === null ? 'HEAD' : 'GET', attemptLimit = { at: now() + policy.requestMs, code: 'REQUEST_TIMEOUT' };
    let row, response, reader, received = 0, result, failure, readError;
    let controller = new AbortController();
    try {
      for (let redirects = 0; ; redirects++) {
        budget.check(attemptLimit);
        if (summary.requests >= policy.requests || records.length >= policy.requests) throw transferError('REQUEST_CEILING', 'Bounded archive request ceiling exceeded');
        row = { method, start, end, attempt, phase: 'headers', elapsedStartMs: elapsed(), status: null, receivedBytes: 0 };
        records.push(row); summary.lastRequest = row; summary.requests++; summary.phase = 'headers';
        response = await bounded(async () => {
          try { return await request(source.url, { method, redirect: 'manual', signal: controller.signal,
            headers: { 'accept-encoding': 'identity', ...(method === 'GET' ? { Range: `bytes=${start}-${end}`, 'If-Match': validator.etag } : {}) } }); }
          catch (error) { throw transportError(error); }
        }, controller, [attemptLimit, { at: now() + policy.headersMs, code: 'HEADERS_TIMEOUT' }]);
        row.status = response.status; row.headers = headers(response); row.headersElapsedMs = elapsed();
        if (response.url && response.url !== source.url) throw transferError('ORIGIN_CHANGED', 'Response URL differs from the exact reviewed source');
        if (![301, 302, 303, 307, 308].includes(response.status)) break;
        const location = response.headers.get('location');
        let target;
        try { target = location && new URL(location, source.url); } catch {}
        row.redirectAllowed = Boolean(target && target.href === source.url);
        // Preserve the original exact-URL rule; a HEAD observation never adds
        // mirrors, origins, credentials, query strings or redirect exceptions.
        if (!row.redirectAllowed || redirects === 3) throw transferError('REDIRECT_BLOCKED', 'Unreviewed archive redirect or redirect ceiling exceeded');
        await cancel(response, null, controller, row, attemptLimit);
        budget.check(attemptLimit); response = undefined; controller = new AbortController();
        row.phase = 'redirect'; row.elapsedEndMs = elapsed(); summary.redirects++;
      }
      if ([408, 429, 500, 502, 503, 504].includes(response.status)) throw transferError('HTTP_TRANSIENT', `Archive HTTP ${response.status}`, true);
      if (method === 'HEAD') {
        try { validateDownloadHeaders(response, source, true); }
        catch (error) { throw transferError('HEAD_HEADERS', error.message); }
        const etag = response.headers.get('etag'), lastModified = response.headers.get('last-modified');
        if (!etag || !/^"[\x21\x23-\x7e]{1,160}"$/.test(etag) || lastModified !== null && !httpDate(lastModified)) {
          throw transferError('VALIDATOR_REQUIRED', 'Bounded strong ETag and a valid optional Last-Modified are required before ranged transfer');
        }
        result = { etag, lastModified };
      } else {
        validateRangeHeaders(response, start, end, source, validator);
        summary.phase = row.phase = 'body'; reader = response.body.getReader();
        const chunks = [], length = end - start + 1;
        for (;;) {
          budget.check(attemptLimit);
          const next = await bounded(async () => {
            try { return await reader.read(); }
            catch (error) { readError = error; throw transportError(error); }
          }, controller, [attemptLimit, { at: now() + policy.idleMs, code: 'IDLE_TIMEOUT' }]);
          if (next.done) break;
          if (!ArrayBuffer.isView(next.value) || next.value.BYTES_PER_ELEMENT !== 1) throw transferError('BODY_CHUNK_TYPE', 'Archive body yielded a non-byte chunk');
          const bytes = Buffer.from(next.value); budget.check(attemptLimit);
          received += bytes.length; summary.receivedBytes += bytes.length; row.receivedBytes = received;
          if (received > length) throw transferError('RANGE_OVERFLOW', 'Range body exceeds its exact declared byte count');
          chunks.push(bytes);
        }
        if (received !== length) throw transferError('RANGE_TRUNCATED', 'Range body ended before its exact declared byte count', true);
        result = { bytes: Buffer.concat(chunks, length), attemptLimit }; budget.check(attemptLimit);
      }
    } catch (error) {
      failure = error?.stockTransferError ? error : Object.assign(transferError('LOCAL_RESPONSE_ERROR', String(error?.message ?? error).slice(0, 300)), { cause: error });
      countError(failure, row);
    }
    try { await cancel(response, reader, controller, row, attemptLimit, failure, readError); }
    catch (error) { failure ??= error; }
    try { budget.check(attemptLimit); } catch (error) { if (!failure) { failure = error; countError(error, row); } }
    if (row) { row.elapsedEndMs = elapsed(); if (!failure) row.phase = 'complete'; }
    if (failure) { summary.discardedBytes += received; throw failure; }
    return result;
  };
  const retried = async (start, end, validator) => {
    for (let attempt = 1; ; attempt++) {
      try { return await one(start, end, validator, attempt); }
      catch (error) {
        if (!error.retryable || summary.cleanupFailures || attempt >= policy.attemptsPerRange || summary.retries >= policy.retries) throw error;
        summary.retries++; summary.phase = 'retry-delay'; emit('retry');
        const delay = policy.retryDelayMs * attempt;
        if (now() + delay >= deadline) throw transferError('WHOLE_BUDGET', 'Archive retry would exceed whole-transfer budget');
        await pause(delay);
        budget.check();
      }
    }
  };
  try {
    emit('start'); budget.check(); summary.validator = await retried(null, null, null);
    let finalAttempt;
    while (summary.committedBytes < source.bytes) {
      const start = summary.committedBytes, end = Math.min(start + policy.rangeBytes, source.bytes) - 1;
      const { bytes, attemptLimit } = await retried(start, end, summary.validator); finalAttempt = attemptLimit;
      budget.check(attemptLimit); summary.phase = 'ordinary-file-write'; await sink(bytes, start); budget.check(attemptLimit);
      summary.phase = 'range-hashing'; md5.update(bytes); budget.check(attemptLimit); hash.update(bytes); budget.check(attemptLimit);
      summary.committedBytes += bytes.length; summary.rangesCompleted++; emit('range-committed');
      budget.check(attemptLimit);
    }
    summary.phase = 'complete-archive-authentication';
    budget.check(finalAttempt);
    const completeMd5 = md5.digest('hex'); budget.check(finalAttempt);
    const completeSha256 = hash.digest('hex'); budget.check(finalAttempt);
    const identity = { bytes: summary.committedBytes, md5: completeMd5, sha256: completeSha256 };
    summary.observedCompleteIdentity = identity;
    try { validateArchiveIdentity(identity, reviewedSha256, source); }
    catch (error) { throw transferError('ARCHIVE_IDENTITY', error.message); }
    budget.check(finalAttempt);
    summary.authenticated = true; summary.status = 'complete-authenticated'; emit('authenticated'); budget.check(finalAttempt);
    budget.completionLimit = finalAttempt;
    return identity;
  } catch (error) {
    const failure = error?.stockTransferError ? error : Object.assign(transferError('LOCAL_OUTPUT_ERROR', String(error?.message ?? error).slice(0, 300)), { cause: error });
    summary.status = 'failed'; summary.authenticated = false; summary.partialFileTrusted = false;
    summary.failure = { phase: summary.phase, ...errorDetails(failure) };
    if (summary.lastError?.code !== summary.failure.code) summary.errors[summary.failure.code] = (summary.errors[summary.failure.code] ?? 0) + 1;
    try { emit('failed'); } catch (secondary) { summary.progressError = String(secondary?.message ?? secondary).slice(0, 300); }
    throw failure;
  } finally { summary.elapsedMs = elapsed(); }
}

function createTransferDetail(filename, bytes, created) {
  canonical(path.dirname(filename));
  if (path.basename(filename) !== 'archive-transfer.json' || Buffer.byteLength(bytes) > 2 * MiB) throw new Error('Bounded fixed transfer-evidence path required');
  const retained = fs.readdirSync(path.dirname(filename)).reduce((n, member) => {
    const st = fs.lstatSync(path.join(path.dirname(filename), member));
    if (!st.isFile() || st.nlink !== 1) throw new Error('Evidence directory contains a nonordinary entry');
    return n + st.size;
  }, 0);
  if (retained + Buffer.byteLength(bytes) > STOCK_LIMITS.evidenceBytes) throw new Error('Aggregate transfer evidence ceiling exceeded');
  const fd = fs.openSync(filename, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600);
  try {
    const st = ordinary(fd, 2 * MiB); created({ dev: st.dev, ino: st.ino });
    put(fd, Buffer.from(bytes, 'utf8')); fs.fsyncSync(fd);
  } finally { fs.closeSync(fd); }
}
function removeTransferDetail(filename, identity) {
  canonical(path.dirname(filename));
  const st = fs.lstatSync(filename, { throwIfNoEntry: false });
  if (!st) return;
  if (path.basename(filename) !== 'archive-transfer.json' || !st.isFile() || st.nlink !== 1 || st.size > 2 * MiB
    || st.dev !== identity.dev || st.ino !== identity.ino) throw new Error('Unconfirmed transfer evidence is not the owned ordinary file');
  fs.unlinkSync(filename);
}
export function persistTransferEvidence(summary, records, evidence, failure, { writeDetail = createTransferDetail,
  removeDetail = removeTransferDetail, diagnostic = message => console.error(message), checkBudget = () => {} } = {}) {
  const filename = path.join(evidence, 'archive-transfer.json');
  let finalFailure = failure;
  const fail = (operation, error, attempt) => {
    const issue = typeof error?.message === 'string' ? error : transferError('LOCAL_EVIDENCE_ERROR', String(error).slice(0, 300));
    (summary.evidenceOutputFailures ??= []).push({ operation, attempt, ...errorDetails(issue) });
    finalFailure ??= issue;
    summary.status = 'failed'; summary.authenticated = false; summary.partialFileTrusted = false;
    summary.failure ??= { phase: 'transfer-evidence-finalization', ...errorDetails(finalFailure) };
    delete summary.evidence;
  };
  const warn = message => {
    try { diagnostic(message.slice(0, 600)); }
    catch (error) { fail('diagnostic', error, 2); }
  };
  if (failure) { summary.status = 'failed'; summary.authenticated = false; summary.partialFileTrusted = false; }
  for (let attempt = 1; attempt <= 2; attempt++) {
    let owned;
    try {
      if (!finalFailure) checkBudget();
      const { evidence: omitted, ...state } = summary;
      const bytes = JSON.stringify({ summary: state, requests: records }, null, 2);
      if (Buffer.byteLength(bytes) > 2 * MiB) throw new Error('Transfer evidence ceiling exceeded');
      writeDetail(filename, bytes, identity => { owned = identity; });
      const digest = sha(bytes);
      if (!finalFailure) checkBudget();
      summary.evidence = { filename: path.basename(filename), confirmed: true, status: summary.status,
        bytes: Buffer.byteLength(bytes), sha256: digest };
      return finalFailure;
    } catch (error) {
      fail('write/flush/close-or-budget', error, attempt);
      if (owned) {
        try { removeDetail(filename, owned); }
        catch (removal) {
          fail('removal', removal, attempt);
          warn('Transfer evidence output was not confirmed; a partial or stale file may remain because removal of the owned file failed. Run remains blocked.');
          summary.evidence = { filename: path.basename(filename), confirmed: false, status: 'unconfirmed-possibly-stale' };
          return finalFailure;
        }
      }
      if (attempt === 2) {
        warn(`Transfer evidence output was not confirmed after two exclusive write attempts; ${owned ? 'the owned partial or stale file was removed' : 'no newly created file was confirmed; no unowned path was removed'}. Run remains blocked.`);
      }
    }
  }
  return finalFailure;
}

// Only the fixed-source guarded caller uses defaults. Small tests inject all
// external boundaries explicitly; no CLI flag changes the source or guard.
export async function downloadStockArchiveFile(filename, reviewedSha256, { summary = {}, evidence } = {}, overrides = {}) {
  if (!Object.keys(overrides).length) requireStockRunner();
  const { source = STOCK_SOURCE, io = fs, request = fetch, checkDisk = diskSpace, createFile = exclusive,
    fileInfo = ordinary, append = put, validatePaths = () => { canonical(path.dirname(filename)); canonical(evidence); },
    now = () => performance.now(), policy = STOCK_TRANSFER, progress = value => console.error(`STOCK_ARCHIVE_TRANSFER ${JSON.stringify(value)}`),
    transferOptions = {}, evidenceOptions = {} } = overrides;
  const budget = transferBudget(policy, now), checkBudget = () => {
    summary.elapsedMs = Math.max(0, Math.round(now() - budget.started)); budget.check(budget.completionLimit);
  };
  const records = []; let fd, identity, failure;
  try {
    Object.assign(summary, { status: 'not-started', expectedBytes: source.bytes, policy,
      authenticated: false, partialFileTrusted: false, observedCompleteIdentity: null, phase: 'disk-preflight' });
    validatePaths(); checkDisk(path.dirname(filename), source.bytes); checkBudget();
    summary.phase = 'ordinary-file-open';
    fd = createFile(filename); checkBudget();
    identity = await transferArchiveRanges(source, reviewedSha256, (bytes, start) => {
      if (fileInfo(fd, source.bytes).size !== start || start + bytes.length > source.bytes) throw new Error('Exclusive partial archive length changed');
      append(fd, bytes);
    }, { request, summary, records, now, policy, progress, ...transferOptions, budget });
    checkBudget(); summary.phase = 'ordinary-file-finalization'; io.fsyncSync(fd); checkBudget(); io.fchmodSync(fd, 0o400); checkBudget();
  } catch (error) { failure = error; }
  finally {
    if (fd !== undefined) {
      try { summary.localFileBytes = fileInfo(fd, source.bytes).size; checkBudget(); }
      catch (error) { failure ??= error; }
      try { io.closeSync(fd); checkBudget(); } catch (error) { failure ??= error; }
    }
    if (failure) { summary.status = 'failed'; summary.authenticated = false; summary.failure ??= { phase: summary.phase, message: String(failure?.message ?? failure).slice(0, 300) }; }
    summary.partialFileTrusted = !failure;
    failure = persistTransferEvidence(summary, records, evidence, failure, { ...evidenceOptions, checkBudget });
  }
  if (failure) throw failure;
  return { ...identity, finalOrigin: new URL(source.url).origin, finalPath: new URL(source.url).pathname,
    retrievedAt: new Date().toISOString(), publishedMd5Matched: true, reviewedSha256Matched: reviewedSha256 ? true : null,
    sha256IsNewObservation: !reviewedSha256, oemSignatureVerified: false };
}

async function download(filename, reviewedSha256, options) {
  requireStockRunner(); return downloadStockArchiveFile(filename, reviewedSha256, options);
}

// The tar parser never passes archive paths to the filesystem. It consumes all
// payloads and the gzip trailer, even after the tar end markers.
class Cursor {
  constructor(stream, limit) { this.iterator = stream[Symbol.asyncIterator](); this.chunk = Buffer.alloc(0); this.at = 0; this.total = 0; this.limit = limit; }
  async part(maximum) {
    while (this.at === this.chunk.length) {
      const next = await this.iterator.next(); if (next.done) return null;
      this.chunk = Buffer.from(next.value); this.at = 0;
      this.total += this.chunk.length;
      if (this.total > this.limit) throw new Error('Resource blocker: decompressed tar ceiling exceeded');
    }
    const n = Math.min(maximum, this.chunk.length - this.at), bytes = this.chunk.subarray(this.at, this.at + n);
    this.at += n; return bytes;
  }
  async take(length) {
    const chunks = []; let remaining = length;
    while (remaining) { const b = await this.part(remaining); if (!b) throw new Error('Truncated tar structure'); chunks.push(b); remaining -= b.length; }
    return Buffer.concat(chunks, length);
  }
  async consume(length, callback = () => {}) {
    while (length) { const b = await this.part(length); if (!b) throw new Error('Truncated tar member'); await callback(b); length -= b.length; }
  }
}
function text(bytes) {
  const end = bytes.indexOf(0), body = end < 0 ? bytes : bytes.subarray(0, end);
  if (end >= 0 && bytes.subarray(end).some(n => n !== 0)) throw new Error('Nonzero tar string padding');
  if (body.some(n => n < 32 || n > 126)) throw new Error('Only bounded printable ASCII tar names/fields are accepted');
  return body.toString('ascii');
}
function octal(bytes) {
  // GNU base-256 sizes have different overflow semantics; deliberately blocked.
  const value = bytes.toString('ascii').replace(/[\0 ]+$/g, '').replace(/^ +/, '');
  if (!/^[0-7]+$/.test(value)) throw new Error('Unsupported or malformed tar octal integer');
  const n = Number.parseInt(value, 8); if (!uint(n)) throw new Error('Unsafe tar integer'); return n;
}
export function safeTarName(raw, directory = false) {
  if (typeof raw !== 'string' || Buffer.byteLength(raw) > STOCK_LIMITS.nameBytes || !raw
    || !/^[A-Za-z0-9_.@+/-]+$/.test(raw) || raw.startsWith('/') || raw.includes('\\')) throw new Error('Unsafe tar member name');
  let name = raw.startsWith('./') ? raw.slice(2) : raw;
  if (directory && name.endsWith('/')) name = name.slice(0, -1);
  if (directory && (name === '' || name === '.')) return '';
  if (name.split('/').some(p => !p || p === '.' || p === '..') || name.includes(':')) throw new Error('Traversal or ambiguous tar member name');
  return name;
}
export function parsePax(bytes, global = false) {
  if (bytes.length > STOCK_LIMITS.extensionBytes) throw new Error('Resource blocker: oversized PAX record');
  const result = {};
  for (let at = 0; at < bytes.length;) {
    const space = bytes.indexOf(32, at);
    if (space < 0 || space - at > 8 || !/^[1-9][0-9]*$/.test(bytes.subarray(at, space).toString())) throw new Error('Malformed PAX length');
    const n = Number(bytes.subarray(at, space).toString()), end = at + n;
    if (end > bytes.length || end <= space + 2 || bytes[end - 1] !== 10) throw new Error('Truncated PAX record');
    const body = bytes.subarray(space + 1, end - 1).toString('utf8'), equal = body.indexOf('=');
    if (equal < 1 || body.includes('\0') || body.includes('\n') || body.includes('\ufffd')) throw new Error('Malformed PAX key/value');
    const key = body.slice(0, equal), value = body.slice(equal + 1);
    if (!['path', 'size', 'uid', 'gid', 'uname', 'gname', 'mtime', 'atime', 'ctime', 'comment'].includes(key)
      || Object.hasOwn(result, key) || global && ['path', 'size'].includes(key)) throw new Error('Unsupported, duplicate or global path/size PAX key');
    if (key === 'path') safeTarName(value, value.endsWith('/'));
    if (key === 'size' && !/^(?:0|[1-9][0-9]*)$/.test(value)) throw new Error('Invalid PAX size');
    result[key] = value; at = end;
  }
  return result;
}
function header(bytes) {
  const check = octal(bytes.subarray(148, 156)); let sum = 0;
  for (let i = 0; i < 512; i++) sum += i >= 148 && i < 156 ? 32 : bytes[i];
  if (sum !== check) throw new Error('Tar header checksum differs');
  const magic = bytes.subarray(257, 263).toString('ascii');
  if (!['ustar\0', 'ustar '].includes(magic)) throw new Error('Only ustar/GNU tar headers are supported');
  const type = bytes[156] === 0 ? '0' : String.fromCharCode(bytes[156]);
  const name = text(bytes.subarray(0, 100)), prefix = magic === 'ustar\0' ? text(bytes.subarray(345, 500)) : '';
  if (text(bytes.subarray(157, 257))) throw new Error('Tar link targets are forbidden');
  return { rawName: prefix ? `${prefix}/${name}` : name, type, bytes: octal(bytes.subarray(124, 136)) };
}
export async function scanTar(stream, { limits = STOCK_LIMITS, begin = () => null, data = () => {}, end = () => {} } = {}) {
  const cursor = new Cursor(stream, limits.tarBytes), entries = [], names = new Map();
  let pendingPax = null, longName = null, globalPax = {}, endSeen = false, trailer = 0, payloadBytes = 0;
  const inventoryHash = createHash('sha256'); let inventoryBytes = 0;
  for (;;) {
    const bytes = await cursor.take(512);
    if (bytes.every(n => n === 0)) {
      if (pendingPax || longName || !(await cursor.take(512)).every(n => n === 0)) throw new Error('Invalid tar end marker or orphaned extension');
      endSeen = true;
      for (;;) { const tail = await cursor.part(64 * 1024); if (!tail) break; trailer += tail.length; if (trailer > limits.trailingTarBytes || tail.some(n => n !== 0)) throw new Error('Nonzero or unbounded data after tar end'); }
      if (trailer % 512) throw new Error('Unaligned tar trailer');
      break;
    }
    const h = header(bytes);
    if (inventoryBytes > limits.inventoryBytes || entries.length >= limits.members) throw new Error('Resource blocker: bounded tar inventory exceeded');
    if (['x', 'g', 'L'].includes(h.type)) {
      if (h.bytes > limits.extensionBytes) throw new Error('Resource blocker: oversized tar extension');
      // Extension pseudo names are recorded but never extracted or interpreted as paths.
      if (h.rawName.length > limits.nameBytes || /[\x00-\x1f\x7f]/.test(h.rawName)) throw new Error('Unsafe tar extension name');
      if (!(h.type === 'L' && h.rawName === '././@LongLink')) safeTarName(h.rawName);
      const body = await cursor.take(h.bytes);
      if (h.type === 'L') {
        if (longName || pendingPax) throw new Error('Conflicting tar name extensions');
        longName = text(body); safeTarName(longName, longName.endsWith('/'));
      } else {
        const pax = parsePax(body, h.type === 'g');
        if (h.type === 'g') globalPax = { ...globalPax, ...pax };
        else { if (pendingPax || longName) throw new Error('Conflicting PAX extensions'); pendingPax = pax; }
      }
      const row = { ...h, name: null, extensionSha256: sha(body), pax: h.type === 'L' ? null : parsePax(body, h.type === 'g') };
      entries.push(row); const line = `${JSON.stringify(row)}\n`; inventoryBytes += Buffer.byteLength(line); inventoryHash.update(line);
      if (inventoryBytes > limits.inventoryBytes) throw new Error('Resource blocker: inventory byte ceiling exceeded');
    } else {
      if (!['0', '5'].includes(h.type)) throw new Error('Tar links, sparse extensions and special files are forbidden');
      const pax = { ...globalPax, ...pendingPax };
      if (Object.hasOwn(pax, 'size') && Number(pax.size) !== h.bytes) throw new Error('PAX size override differs from tar header');
      const resolvedName = pax.path ?? longName ?? h.rawName;
      // Check both the raw header path and the final PAX/GNU-resolved path.
      safeTarName(h.rawName, h.type === '5');
      const name = safeTarName(resolvedName, h.type === '5');
      if (names.has(name) || h.type === '5' && h.bytes !== 0) throw new Error('Duplicate normalized tar member or nonempty directory');
      for (let parent = path.posix.dirname(name); parent !== '.' && parent !== '/'; parent = path.posix.dirname(parent)) {
        if (names.get(parent) === '0') throw new Error('Tar member descends through an ordinary file');
      }
      if (h.type === '0' && [...names.keys()].some(n => n.startsWith(`${name}/`))) throw new Error('Tar ordinary file shadows a directory');
      if (h.bytes > limits.memberBytes || (payloadBytes += h.bytes) > limits.tarBytes) throw new Error('Resource blocker: oversized tar member or aggregate');
      names.set(name, h.type);
      const row = { ...h, name, resolvedName, pax: pendingPax, gnuLongName: longName };
      entries.push(row); const line = `${JSON.stringify(row)}\n`; inventoryBytes += Buffer.byteLength(line); inventoryHash.update(line);
      if (inventoryBytes > limits.inventoryBytes) throw new Error('Resource blocker: inventory byte ceiling exceeded');
      const state = await begin(row);
      await cursor.consume(h.bytes, chunk => data(row, chunk, state)); await end(row, state);
      pendingPax = null; longName = null;
    }
    const padding = (512 - h.bytes % 512) % 512;
    if (padding && (await cursor.take(padding)).some(n => n !== 0)) throw new Error('Nonzero tar member padding');
  }
  if (!endSeen || !entries.length) throw new Error('Complete nonempty tar required');
  return { entries, sha256: inventoryHash.digest('hex'), inventoryBytes, tarBytes: cursor.total, payloadBytes,
    tarIntegrityVerified: true, endMarkersVerified: true };
}
async function gzipPass(filename, callbacks) {
  const fd = readOnly(filename, STOCK_SOURCE.bytes), input = fs.createReadStream('', { fd, highWaterMark: 64 * 1024 });
  const gzip = createGunzip({ chunkSize: 64 * 1024 });
  // The stream owns fd: pipeline awaits its close and propagates close errors.
  // destroy() closes supplied descriptors too; never close fd independently.
  const inventory = await pipeline(input, gzip, async stream => scanTar(stream, callbacks));
  return { ...inventory, gzipIntegrityVerified: true };
}

// These names are a selection policy, not an observed archive inventory. Full
// exact member names are fixed only after the first complete verified pass.
export function imageMember(name) {
  const match = /^(?:[A-Za-z0-9_.+-]+\/)?images\/([A-Za-z0-9_.+-]+)$/.exec(name ?? '');
  return match?.[1] ?? null;
}
export function selectCandidates(entries, limits = STOCK_LIMITS) {
  const ordinary = entries.filter(e => e.type === '0'), candidates = ordinary.filter(e => ['super.img', 'super_empty.img', 'super_metadata.img'].includes(imageMember(e.name)));
  const splitCandidates = ordinary.filter(e => /^super(?:[_.-].*)?$/.test(imageMember(e.name) ?? '') && !candidates.includes(e));
  if (candidates.length > limits.candidates || candidates.reduce((n, e) => n + e.bytes, 0) > limits.extractedBytes) throw new Error('Resource blocker: metadata candidate extraction ceiling exceeded');
  const roots = new Set(candidates.map(e => e.name.slice(0, e.name.lastIndexOf('/images/') + 1)));
  if (roots.size > 1) throw new Error('Multiple candidate archive roots are ambiguous');
  return { candidates: candidates.map(e => ({ name: e.name, bytes: e.bytes })),
    splitCandidates: splitCandidates.map(e => ({ name: e.name, bytes: e.bytes })),
    selectionScope: 'only exact monolithic super/empty/metadata basenames under one inventory-observed images directory; other naming/split layouts require review' };
}
export function componentBinding(comparisons) {
  const checked = Object.entries(OTA_COMPONENTS).map(([name, pin]) => {
    const found = comparisons.filter(e => imageMember(e.name) === name);
    return { component: name, selectedOta: pin, fastbootMembers: found,
      wholeMemberByteMatch: found.length === 1 && found[0].bytes === pin.bytes && found[0].sha256 === pin.sha256 };
  });
  return { selectedOta: { filename: 'miui_VAYUGlobal_V12.0.6.0.RJUMIXM_eccd7da42b_11.0.zip',
    md5: 'eccd7da42b35f027c314b508d4675e31', sha256: 'f719ac40851716032ed5ae85a073537511839603ddb8b926ba854ce772439339',
    evidenceRun: '47996562939', evidenceReportSha256: '32dff4e8edda1b21fd3edaa8c78836e152b063b414f9fd58d1560f5f8ac58c91' },
  comparisons: checked, fourComponentByteComparisonsMatched: checked.every(c => c.wholeMemberByteMatch),
  selectedRecoveryOtaGeometryLinked: false,
  scope: 'Whole-member byte comparisons against reviewed selected-OTA component hashes only; no padding normalization, build identity or whole-ROM equivalence inferred' };
}
function at(fd, offset, length, maximum = STOCK_LIMITS.metadataBytes) {
  const st = ordinary(fd);
  if (!uint(offset) || !uint(length) || length > maximum || offset > st.size - length) throw new Error('Truncated or unbounded image span');
  const bytes = Buffer.alloc(length);
  for (let n = 0; n < length;) { const count = fs.readSync(fd, bytes, n, length - n, offset + n); if (!count) throw new Error('Short image read'); n += count; }
  return bytes;
}
export function classifyImage(prefix, bytes) {
  if (!Buffer.isBuffer(prefix) || !uint(bytes) || prefix.length > bytes) throw new Error('Bounded image prefix required');
  if (prefix.length >= 4 && prefix.readUInt32LE(0) === 0xed26ff3a) return 'android-sparse';
  if (prefix.length >= 4 && prefix.readUInt32LE(0) === 0x616c4467) return 'compact-liblp';
  if ([4096, 8192].some(n => prefix.length >= n + 4 && prefix.readUInt32LE(n) === 0x616c4467)) return 'raw-super';
  return 'unrecognized';
}
export function geometryBounds(block, compact = false, bytes = STOCK_LIMITS.normalizedBytes) {
  if (block.length !== 4096 || block.readUInt32LE(0) !== 0x616c4467 || block.readUInt32LE(4) !== 52) throw new Error('Malformed geometry prefix');
  const maximum = block.readUInt32LE(40), slots = block.readUInt32LE(44), logicalBlockBytes = block.readUInt32LE(48);
  const metadataEnd = 12288 + 2 * maximum * slots;
  if (!maximum || maximum % 512 || maximum > STOCK_LIMITS.metadataMaxBytes || slots < 1 || slots > STOCK_LIMITS.metadataSlots
    || logicalBlockBytes < 512 || logicalBlockBytes > MiB || logicalBlockBytes % 512
    || metadataEnd > STOCK_LIMITS.metadataBytes || (!compact && metadataEnd > bytes)) throw new Error('Resource/format blocker: metadata geometry bounds unsupported or truncated');
  return { maximum, slots, logicalBlockBytes, metadataEnd };
}
// Safety preflight only. Actual format/checksum acceptance comes from pinned
// liblp. In particular, R does not check block_devices.entry_size itself.
export function metadataBounds(blob, maximum) {
  if (blob.length < 128) throw new Error('Truncated metadata header');
  const size = blob.readUInt32LE(8), tables = blob.readUInt32LE(44);
  if (![128, 256].includes(size) || size + tables > maximum || size + tables > blob.length) throw new Error('Truncated or oversized metadata tables');
  const regions = [];
  let entries = 0;
  for (const [offset, expected] of [[80, 52], [92, 24], [104, 48], [116, 64]]) {
    const start = blob.readUInt32LE(offset), count = blob.readUInt32LE(offset + 4), stride = blob.readUInt32LE(offset + 8);
    entries += count;
    if (stride !== expected || entries > 1024 || start + count * stride > tables) throw new Error('Unsafe metadata descriptor or entry stride');
    if (count) regions.push({ start, end: start + count * stride });
  }
  regions.sort((a, b) => a.start - b.start);
  if (regions.some((r, i) => i && r.start < regions[i - 1].end)) throw new Error('Overlapping metadata tables');
  return { headerBytes: size, tablesBytes: tables, serializedBytes: size + tables };
}
export function verifySerializedChecksums(geometry, blob) {
  const bounds = geometryBounds(geometry, true), g = Buffer.from(geometry.subarray(0, 52));
  g.fill(0, 8, 40);
  if (sha(g) !== geometry.subarray(8, 40).toString('hex')) throw new Error('Independent geometry SHA-256 mismatch');
  const parsed = metadataBounds(blob, bounds.maximum), h = Buffer.from(blob.subarray(0, parsed.headerBytes));
  if (h.readUInt32LE(0) !== 0x414c5030 || h.readUInt16LE(4) !== 10 || h.readUInt16LE(6) > 2
    || (h.readUInt16LE(6) < 2 ? 128 : 256) !== parsed.headerBytes) throw new Error('Unsupported metadata header magic/version/size');
  h.fill(0, 12, 44);
  if (sha(h) !== blob.subarray(12, 44).toString('hex')) throw new Error('Independent metadata header SHA-256 mismatch');
  if (sha(blob.subarray(parsed.headerBytes, parsed.serializedBytes)) !== blob.subarray(48, 80).toString('hex')) throw new Error('Independent metadata tables SHA-256 mismatch');
  return { serializedSha256: sha(blob.subarray(0, parsed.serializedBytes)), independentSerializedChecksumsVerified: true };
}
export function sparseHeader(bytes, sourceBytes, limits = STOCK_LIMITS) {
  if (bytes.length !== 28 || bytes.readUInt32LE(0) !== 0xed26ff3a || bytes.readUInt16LE(4) !== 1 || bytes.readUInt16LE(6) !== 0
    || bytes.readUInt16LE(8) !== 28 || bytes.readUInt16LE(10) !== 12) throw new Error('Unsupported or malformed Android sparse header');
  const block = bytes.readUInt32LE(12), blocks = bytes.readUInt32LE(16), chunks = bytes.readUInt32LE(20), expanded = block * blocks;
  if (!uint(sourceBytes) || sourceBytes < 28 || block < 512 || block > MiB || block % 512 || !blocks || !chunks
    || chunks > limits.sparseChunks || expanded > limits.normalizedBytes) throw new Error('Resource blocker: sparse expansion or chunk ceiling exceeded');
  return { blockBytes: block, blocks, chunks, expandedBytes: expanded, imageChecksum: bytes.readUInt32LE(24) };
}
export function sparseChunk(header, info, cursor, covered, sourceBytes) {
  if (header.length !== 12 || header.readUInt16LE(2) !== 0) throw new Error('Malformed sparse chunk');
  const type = header.readUInt16LE(0), blocks = header.readUInt32LE(4), size = header.readUInt32LE(8);
  const payload = type === 0xcac1 ? blocks * info.blockBytes : type === 0xcac2 || type === 0xcac4 ? 4 : type === 0xcac3 ? 0 : -1;
  if (payload < 0 || size !== 12 + payload || cursor > sourceBytes - size || covered + blocks > info.blocks
    || type === 0xcac4 && blocks !== 0 || type !== 0xcac4 && blocks === 0) throw new Error('Sparse chunk type, length or raw address bounds differ');
  return { type, blocks, size, covered: covered + blocks };
}
function preflightSparse(filename) {
  const fd = readOnly(filename);
  try {
    const bytes = ordinary(fd).size, info = sparseHeader(at(fd, 0, 28), bytes); let cursor = 28, covered = 0;
    for (let i = 0; i < info.chunks; i++) { const c = sparseChunk(at(fd, cursor, 12), info, cursor, covered, bytes); cursor += c.size; covered = c.covered; }
    if (cursor !== bytes || covered !== info.blocks) throw new Error('Sparse file has trailing bytes or incomplete raw block coverage');
    return { ...info, structuralPreflightPassed: true, splitSemanticsResolved: false };
  } finally { fs.closeSync(fd); }
}

const decimal = value => {
  if (typeof value !== 'string' || !/^(?:0|[1-9][0-9]{0,19})$/.test(value) || BigInt(value) > (1n << 64n) - 1n) throw new Error('Exact uint64 decimal string required');
  return BigInt(value);
};
export function validateTopology(metadata) {
  const g = metadata.geometry, devices = metadata.blockDevices, groups = metadata.groups, parts = metadata.partitions, extents = metadata.extents;
  if (!g || !Array.isArray(devices) || !devices.length || !Array.isArray(groups) || !Array.isArray(parts) || !Array.isArray(extents)
    || [devices, groups, parts, extents].some(a => a.length > 1024)) throw new Error('Complete bounded decoded liblp tables required');
  const maximum = g.metadataMaxBytes, slots = g.metadataSlots, block = BigInt(g.logicalBlockBytes);
  if (!Number.isInteger(maximum) || maximum < 512 || maximum > MiB || maximum % 512 || !Number.isInteger(slots) || slots < 1 || slots > 8
    || block < 512n || block > BigInt(MiB) || block % 512n) throw new Error('Decoded geometry bounds differ');
  const metadataEnd = 12288n + 2n * BigInt(maximum) * BigInt(slots), names = rows => {
    const seen = new Set(); for (const r of rows) {
      if (!/^[A-Za-z0-9_]{1,36}$/.test(r.name) || seen.has(r.name)) throw new Error('Unsafe or duplicate decoded table name');
      if (r.nameHex !== undefined && r.nameHex !== Buffer.concat([Buffer.from(r.name, 'ascii'), Buffer.alloc(36 - r.name.length)]).toString('hex')) throw new Error('Invalid fixed-array table name padding');
      seen.add(r.name);
    }
  };
  if (metadataEnd > BigInt(STOCK_LIMITS.metadataBytes)) throw new Error('Resource blocker: decoded metadata region exceeds bound');
  names(devices); names(groups); names(parts);
  const ranges = devices.map(() => []), groupBytes = groups.map(() => 0n), owners = new Set();
  for (const [i, d] of devices.entries()) {
    const size = decimal(d.sizeBytes), first = decimal(d.firstLogicalSector);
    if (!size || size % 512n || first * 512n > size || (i === 0 && first * 512n < metadataEnd)
      || !uint(d.alignmentBytes) || !uint(d.alignmentOffsetBytes) || d.alignmentBytes % 512 || d.alignmentOffsetBytes % 512
      || d.alignmentBytes && d.alignmentOffsetBytes >= d.alignmentBytes) throw new Error('Invalid backing device bounds or alignment');
  }
  const partitions = [];
  for (const p of parts) {
    if (!uint(p.firstExtentIndex) || !uint(p.numExtents) || p.firstExtentIndex > extents.length
      || p.numExtents > extents.length - p.firstExtentIndex || !uint(p.groupIndex) || p.groupIndex >= groups.length) throw new Error('Invalid partition extent/group index');
    let sectors = 0n;
    for (let i = p.firstExtentIndex; i < p.firstExtentIndex + p.numExtents; i++) {
      if (owners.has(i)) throw new Error('Extent index has multiple owners'); owners.add(i);
      const e = extents[i], count = decimal(e.numSectors), start = decimal(e.targetData);
      if (!count || count * 512n % block || sectors + count > ((1n << 64n) - 1n) / 512n) throw new Error('Extent or partition size overflow/alignment');
      sectors += count;
      if (e.targetType === 0) {
        if (!uint(e.targetSource) || e.targetSource >= devices.length) throw new Error('Invalid extent block device index');
        const d = devices[e.targetSource], size = decimal(d.sizeBytes) / 512n;
        if (start < decimal(d.firstLogicalSector) || start > size || count > size - start
          || d.alignmentBytes && (start * 512n - BigInt(d.alignmentOffsetBytes)) % BigInt(d.alignmentBytes)) throw new Error('Extent exceeds stored backing-device bounds/alignment');
        ranges[e.targetSource].push({ start, end: start + count });
      } else if (e.targetType !== 1 || start !== 0n || e.targetSource !== 0) throw new Error('Invalid extent target type or zero target fields');
    }
    const bytes = sectors * 512n; groupBytes[p.groupIndex] += bytes;
    if (groupBytes[p.groupIndex] > (1n << 64n) - 1n) throw new Error('Group size arithmetic exceeds uint64');
    partitions.push({ name: p.name, bytes: String(bytes) });
  }
  if (owners.size !== extents.length) throw new Error('Unowned extent table records');
  for (const range of ranges) {
    range.sort((a, b) => a.start < b.start ? -1 : a.start > b.start ? 1 : 0);
    for (let i = 1; i < range.length; i++) if (range[i].start < range[i - 1].end) throw new Error('Overlapping extents within one metadata slot/device');
  }
  groups.forEach((group, i) => { const max = decimal(group.maximumBytes); if (max && groupBytes[i] > max) throw new Error('Group usage exceeds stored maximum'); });
  return { independentAuditChecksPassed: true, metadataEndBytes: String(metadataEnd), partitions,
    groups: groups.map((group, i) => ({ name: group.name, usedBytes: String(groupBytes[i]), maximumBytes: group.maximumBytes })) };
}

export function validateDecodedReport(report) {
  if (report?.schema !== 1 || report.readerRevision !== STOCK_PINS.core.revision || report.defaultPartitionOpenerUsed !== false
    || report.inputDescriptorsReadOnly !== true || !['compact-liblp', 'raw-super'].includes(report.format)
    || !Array.isArray(report.geometryCopies) || !Array.isArray(report.geometryViews)) throw new Error('Complete pinned native metadata report required');
  const compact = report.format === 'compact-liblp', expected = compact ? [['compact', 0]] : [['primary', 4096], ['backup', 8192]];
  if (report.geometryCopies.length !== expected.length) throw new Error('Missing original geometry-copy result');
  const bounded = [];
  for (const [index, [name, offset]] of expected.entries()) {
    const g = report.geometryCopies[index];
    if (g.copy !== name || g.offsetBytes !== offset || typeof g.liblpAccepted !== 'boolean' || typeof g.auditBoundsSupported !== 'boolean'
      || g.auditBoundsSupported && !g.liblpAccepted) throw new Error('Invalid native geometry-copy identity or status');
    if (g.auditBoundsSupported) bounded.push(g);
  }
  if (report.geometryViews.length !== bounded.length) throw new Error('Every bounded original geometry needs its complete copy/slot view');
  let accepted = 0;
  for (const [index, view] of report.geometryViews.entries()) {
    const g = bounded[index];
    if (view.copy !== g.copy || JSON.stringify(view.geometry) !== JSON.stringify(g.geometry)) throw new Error('Native geometry-view identity differs');
    const maximum = view.geometry.metadataMaxBytes, slots = view.geometry.metadataSlots;
    if (!uint(maximum) || maximum < 512 || maximum > STOCK_LIMITS.metadataMaxBytes || maximum % 512
      || !uint(slots) || slots < 1 || slots > STOCK_LIMITS.metadataSlots || 12288 + 2 * maximum * slots > STOCK_LIMITS.metadataBytes
      || view.metadataEndBytes !== 12288 + 2 * maximum * slots || !Array.isArray(view.copies)
      || view.copies.length !== (compact ? 1 : 2 * slots)) throw new Error('Incomplete native metadata slot/copy inventory');
    const identities = new Set();
    for (const copy of view.copies) {
      const validIdentity = compact ? copy.copy === 'compact' && copy.slot === null && copy.offsetBytes === 4096
        : ['primary', 'backup'].includes(copy.copy) && uint(copy.slot) && copy.slot < slots
          && copy.offsetBytes === 12288 + maximum * copy.slot + (copy.copy === 'backup' ? maximum * slots : 0);
      const identity = `${copy.copy}:${copy.slot}`;
      if (!validIdentity || identities.has(identity) || typeof copy.safetyPreflightPassed !== 'boolean' || typeof copy.liblpCalled !== 'boolean'
        || typeof copy.liblpAccepted !== 'boolean' || copy.liblpCalled && !copy.safetyPreflightPassed
        || copy.liblpAccepted && (!copy.liblpCalled || !copy.metadata || !/^[a-f0-9]{64}$/.test(copy.serializedSha256 ?? ''))
        || !copy.liblpAccepted && copy.metadata) throw new Error('Invalid, duplicate or omitted native metadata-copy result');
      identities.add(identity); if (copy.liblpAccepted) accepted++;
    }
  }
  if (report.serializedMetadataRead !== (accepted > 0)) throw new Error('Native serialized read status differs from its copy results');
  const controls = ['corruptHeaderChecksumRejected', 'corruptTablesChecksumRejected', 'truncatedMetadataRejected', 'corruptGeometryChecksumRejected'];
  if (accepted && (!report.memoryControls || Object.keys(report.memoryControls).length !== controls.length
    || controls.some(key => typeof report.memoryControls[key] !== 'boolean'))) throw new Error('Every actual native memory control needs its own result');
  return report;
}

export function validateReallocationReport(result, decoded) {
  validateDecodedReport(decoded);
  const originals = decoded.geometryViews.flatMap(view => view.copies.filter(c => c.liblpAccepted).map(copy => ({ view, copy })));
  if (result?.schema !== 1 || result.readerRevision !== STOCK_PINS.core.revision || result.defaultPartitionOpenerUsed !== false
    || result.inputDescriptorsReadOnly !== true || result.kind !== 'ordinary-file-candidate-reallocation'
    || result.importedWithNullOpener !== true || result.partitionTableWriterUsed !== false || result.logicalImagePayloadsRead !== false
    || !originals.length || originals.length > STOCK_LIMITS.reallocationCopies || !Array.isArray(result.replays)
    || result.replays.length !== originals.length) throw new Error('Complete ordinary-file reallocation of every accepted original copy required');
  const same = (a, b) => JSON.stringify(a) === JSON.stringify(b), files = new Set();
  const memory = ['corruptHeaderChecksumRejected', 'corruptTablesChecksumRejected', 'truncatedMetadataRejected', 'corruptGeometryChecksumRejected'];
  const capacity = ['groupCapacityOverflowRejected', 'physicalCapacityOverflowRejected'];
  let totalBytes = 0;
  for (const [index, replay] of result.replays.entries()) {
    const { view, copy } = originals[index], original = copy.metadata, m = replay.metadata, output = replay.output;
    validateTopology(original);
    if (replay.geometryCopy !== view.copy || replay.copy !== copy.copy || replay.slot !== copy.slot
      || replay.originalSerializedSha256 !== copy.serializedSha256 || replay.importedGeometryAndBackingPreserved !== true
      || replay.geometryAndBackingPreserved !== true || replay.readbackVerified !== true
      || !m || !same(m.geometry, original.geometry) || !same(m.geometry, view.geometry) || !same(m.blockDevices, original.blockDevices)
      || original.blockDevices.length !== 1 || original.blockDevices[0].name !== 'super' || original.blockDevices[0].flags !== 0
      || original.groups.some(g => g.flags !== 0) || original.partitions.some(p => (p.attributes & ~1) !== 0)) {
      throw new Error('Original copy identity, null-opener import or authentic geometry/backing preservation differs; suffixed/alternate topology is unsupported');
    }
    const topology = validateTopology(m), group = m.groups.findIndex(g => g.name === STOCK_REALLOCATION.group);
    if (m.groups.length !== 2 || group < 0 || m.groups[group].maximumBytes !== STOCK_REALLOCATION.groupMaximumBytes
      || m.groups.some(g => g.flags !== 0 || g.name !== STOCK_REALLOCATION.group && (g.name !== 'default' || g.maximumBytes !== '0'))
      || !same(topology.partitions, STOCK_REALLOCATION.partitions) || m.partitions.some(p => p.attributes !== 1 || p.groupIndex !== group || !p.numExtents)
      || m.extents.some(e => e.targetType !== 0)) throw new Error('Exact five AVB-complete sizes, linear extents and reviewed group/readonly policy required');
    for (const [controls, keys] of [[replay.memoryControls, memory], [replay.capacityControls, capacity]]) {
      if (!controls || Object.keys(controls).length !== keys.length || keys.some(key => controls[key] !== true)) throw new Error('Every native replay corruption and capacity control must pass');
    }
    if (!output || !/^reallocated-[0-3]-(primary|backup|compact)-(primary|backup|compact)-[0-7]\.img$/.test(output.filename ?? '')
      || files.has(output.filename) || !uint(output.bytes) || output.bytes < 4224 || output.bytes > 4096 + m.geometry.metadataMaxBytes
      || !/^[a-f0-9]{64}$/.test(output.sha256 ?? '') || !/^[a-f0-9]{64}$/.test(output.serializedSha256 ?? '')) throw new Error('Bounded independent exclusive compact output identity required');
    files.add(output.filename); totalBytes += output.bytes;
    if (totalBytes > STOCK_LIMITS.reallocationBytes) throw new Error('Resource blocker: aggregate compact reallocation outputs exceed bound');
  }
  return result;
}

export function validateReallocationOutput(bytes, replay) {
  if (!Buffer.isBuffer(bytes) || bytes.length !== replay.output.bytes || bytes.length > 4096 + STOCK_LIMITS.metadataMaxBytes
    || sha(bytes) !== replay.output.sha256) throw new Error('Actual ordinary compact output length/SHA-256 differs');
  const g = bytes.subarray(0, 4096), bounds = geometryBounds(g, true), blob = bytes.subarray(4096);
  const parsed = metadataBounds(blob, bounds.maximum), independent = verifySerializedChecksums(g, blob), m = replay.metadata;
  if (4096 + parsed.serializedBytes !== bytes.length || independent.serializedSha256 !== replay.output.serializedSha256
    || bounds.maximum !== m.geometry.metadataMaxBytes || bounds.slots !== m.geometry.metadataSlots
    || bounds.logicalBlockBytes !== m.geometry.logicalBlockBytes || parsed.headerBytes !== m.header?.headerBytes
    || parsed.tablesBytes !== m.header?.tablesBytes) throw new Error('Actual compact serialization/readback geometry, tables or exact end differs');
  return independent;
}

function reallocationAuditControls(metadata) {
  const overlap = structuredClone(metadata), overflow = structuredClone(metadata);
  const duplicate = { ...overlap.partitions[0], name: 'overlap_control', firstExtentIndex: overlap.extents.length, numExtents: 1 };
  if (duplicate.nameHex !== undefined) duplicate.nameHex = Buffer.from(duplicate.name.padEnd(36, '\0'), 'ascii').toString('hex');
  overlap.partitions.push(duplicate);
  overlap.extents.push({ ...overlap.extents[overlap.partitions[0].firstExtentIndex] });
  overflow.extents[0].numSectors = '18446744073709551615';
  for (const [m, expected] of [[overlap, /Overlapping extents/], [overflow, /size overflow\/alignment/]]) {
    let failure;
    try { validateTopology(m); } catch (error) { failure = error; }
    if (!failure || !expected.test(failure.message)) throw new Error('Independent replay overlap/uint64-overflow negative control failed');
  }
  return { overlapRejectedByIndependentAudit: true, uint64OverflowRejectedByIndependentAudit: true };
}

function command(program, args, root, evidence, label, timeout = 600000) {
  requireStockRunner();
  const result = spawnSync(program, args, { cwd: root, encoding: 'utf8', timeout,
    maxBuffer: STOCK_LIMITS.logBytes, env: { ...process.env, GH_TOKEN: '', GITHUB_TOKEN: '', GIT_TERMINAL_PROMPT: '0' } });
  const out = result.stdout ?? '', err = result.stderr ?? '';
  write(path.join(evidence, `${label}.log`), `${out}${err}`, 2 * STOCK_LIMITS.logBytes);
  if (result.error || result.status !== 0 || result.signal) throw new Error(`Runner stage ${label} failed (${result.error?.code ?? result.status ?? result.signal}); see bounded GitHub evidence log`);
  return out;
}
function checkSources(aosp, root, evidence, label) {
  const checked = {};
  for (const [provider, pin] of Object.entries(STOCK_PINS).filter(([key]) => key !== 'schema')) {
    const directory = canonical(path.join(aosp, provider));
    const git = (args, suffix) => command('git', ['-c', 'credential.helper=', ...args], directory, evidence, `${label}-${provider}-${suffix}`).trim();
    if (git(['rev-parse', 'HEAD'], 'head') !== pin.revision || git(['rev-parse', 'HEAD^{tree}'], 'tree') !== pin.tree
      || git(['status', '--porcelain', '--untracked-files=all'], 'status')) throw new Error('Pinned AOSP complete commit/tree or clean source status differs');
    const anchors = {};
    for (const [name, expected] of Object.entries(pin.anchors)) {
      const filename = path.join(directory, name);
      if (fs.realpathSync(filename) !== filename) throw new Error('Source anchor symlinks are forbidden');
      const fd = readOnly(filename, 4 * MiB); let bytes; try { bytes = fs.readFileSync(fd); } finally { fs.closeSync(fd); }
      if ((anchors[name] = sha(bytes)) !== expected) throw new Error(`Pinned source anchor differs: ${provider}/${name}`);
    }
    checked[provider] = { revision: pin.revision, tree: pin.tree, anchors };
  }
  return checked;
}
function compiledSources(build, aosp) {
  return JSON.parse(fs.readFileSync(path.join(build, 'compile_commands.json'))).map(row => {
    const filename = path.resolve(row.file), provider = Object.keys(STOCK_PINS).filter(k => k !== 'schema').find(k => filename.startsWith(`${aosp}/${k}/`));
    const base = provider ? path.join(aosp, provider) : harness;
    if (!filename.startsWith(`${base}/`) || fs.realpathSync(filename) !== filename) throw new Error('Unexpected native compilation provider');
    return { provider: provider ?? 'harness', member: path.relative(base, filename), sha256: sha(fs.readFileSync(filename)) };
  });
}
function native(binary, args, root, evidence, label) {
  const text = command(binary, args, root, evidence, label, 10 * 60 * 1000);
  if (Buffer.byteLength(text) > STOCK_LIMITS.nativeOutputBytes) throw new Error('Native report ceiling exceeded');
  const result = JSON.parse(text);
  if (result.schema !== 1 || result.readerRevision !== STOCK_PINS.core.revision || result.defaultPartitionOpenerUsed !== false
    || result.inputDescriptorsReadOnly !== true) throw new Error('Native pinned reader/scope contract differs');
  return result;
}

export async function replayStockReallocation(binary, filename, decoded, root, evidence, index, overrides = {}) {
  if (!Object.keys(overrides).length) requireStockRunner();
  if (!uint(index) || index >= STOCK_LIMITS.candidates) throw new Error('Bounded fixed member index required for replay');
  const ops = { native, readOnly, ordinary, at, io: fs, write, ...overrides };
  const prefix = `reallocated-${index}`;
  const result = validateReallocationReport(ops.native(binary, ['reallocate', filename, path.join(root, 'inputs', prefix)],
    root, evidence, `reallocate-${index}`), decoded);
  let ordinaryFileBytes = 0;
  for (const replay of result.replays) {
    if (replay.output.filename !== `${prefix}-${replay.geometryCopy}-${replay.copy}-${replay.slot ?? 0}.img`) throw new Error('Native output filename differs from its original copy identity');
    const fd = ops.readOnly(path.join(root, 'inputs', replay.output.filename), 4096 + STOCK_LIMITS.metadataMaxBytes);
    try {
      if (ops.ordinary(fd, 4096 + STOCK_LIMITS.metadataMaxBytes).size !== replay.output.bytes) throw new Error('Ordinary replay output length differs');
      validateReallocationOutput(ops.at(fd, 0, replay.output.bytes, 4096 + STOCK_LIMITS.metadataMaxBytes), replay);
    } finally { ops.io.closeSync(fd); }
    replay.auditControls = reallocationAuditControls(replay.metadata);
    replay.outputIndependentlyVerified = true; ordinaryFileBytes += replay.output.bytes;
  }
  const text = JSON.stringify(result, null, 2), name = `reallocation-${index}.json`;
  ops.write(path.join(evidence, name), text, STOCK_LIMITS.nativeOutputBytes);
  return { ordinaryFileReallocationValidated: true, acceptedCopyCount: result.replays.length, ordinaryFileBytes,
    numericInputs: STOCK_REALLOCATION,
    scope: 'Separate compact ordinary candidates per accepted original copy; no raw-super transaction, logical payloads, OTA binding or hardware proof',
    replays: result.replays.map(({ metadata, ...replay }) => replay),
    evidence: { filename: name, bytes: Buffer.byteLength(text), sha256: sha(text) } };
}
function controlFile(root, label, prefix, flips = [], truncate) {
  const bytes = Buffer.from(prefix.subarray(0, truncate ?? prefix.length));
  for (const offset of flips) { if (!uint(offset) || offset >= bytes.length) throw new Error('Corruption span outside bounded fixture'); bytes[offset] ^= 0x40; }
  const filename = path.join(root, 'inputs', `control-${label}.img`); write(filename, bytes, STOCK_LIMITS.metadataBytes); fs.chmodSync(filename, 0o400);
  return filename;
}
function copyControls(binary, filename, result, root, evidence, label) {
  if (result.format !== 'raw-super' || result.geometryCopiesAgree !== true) return { executed: false, reason: 'Only agreeing full-raw geometry with two valid slot-0 copies supports fallback controls' };
  const view = result.geometryViews.find(v => v.copy === 'primary');
  const copies = view?.copies.filter(c => c.slot === 0);
  if (copies?.length !== 2 || copies.some(c => !c.liblpAccepted || !c.metadata)) return { executed: false, reason: 'Both original slot-0 copies must be accepted before fallback controls' };
  const fd = readOnly(filename); let prefix;
  try { prefix = at(fd, 0, view.metadataEndBytes); } finally { fs.closeSync(fd); }
  const primary = copies.find(c => c.copy === 'primary').offsetBytes, backup = copies.find(c => c.copy === 'backup').offsetBytes;
  const scenarios = [
    ['primary-metadata-corrupt', [primary + 12], true], ['both-metadata-corrupt', [primary + 12, backup + 12], false],
    ['primary-geometry-corrupt', [4096 + 8], true], ['both-geometry-corrupt', [4096 + 8, 8192 + 8], false],
  ];
  const controls = [];
  const original = native(binary, ['read-slot', filename, '0'], root, evidence, `${label}-original-slot-0`);
  if (!original.readerCalled || original.safetyBlocked || !original.readSucceeded) throw new Error('Actual original slot-0 normal read failed before copy controls');
  for (const [name, flips, accepted] of scenarios) {
    const f = controlFile(root, `${label}-${name}`, prefix, flips);
    const observed = native(binary, ['read-slot', f, '0'], root, evidence, `${label}-${name}`);
    if (observed.readerCalled !== true || observed.safetyBlocked || observed.readSucceeded !== accepted) throw new Error(`Actual native fallback/rejection control failed: ${name}`);
    controls.push({ name, expectedReadSucceeded: accepted, ...observed });
  }
  const invalid = native(binary, ['read-slot', filename, String(view.geometry.metadataSlots)], root, evidence, `${label}-invalid-slot`);
  if (!invalid.readerCalled || invalid.safetyBlocked || invalid.readSucceeded) throw new Error('Actual liblp out-of-range slot rejection failed');
  return { executed: true, prefixOnlyOrdinaryFixtures: true, sourcePayloadCopied: false, original, controls, invalidSlotRejected: true };
}
function evidenceSize(directory) {
  let bytes = 0;
  for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
    if (!entry.isFile()) throw new Error('Evidence output must contain ordinary files only');
    const st = fs.lstatSync(path.join(directory, entry.name)); if (!st.isFile() || st.nlink !== 1) throw new Error('Evidence link forbidden'); bytes += st.size;
  }
  if (bytes > STOCK_LIMITS.evidenceBytes) throw new Error('Resource blocker: GitHub evidence ceiling exceeded');
  return bytes;
}

function replaceFinalOutput(filename, bytes, maximum) {
  if (Buffer.byteLength(bytes) > maximum) throw new Error('Bounded final output required');
  // Verify the retained ordinary file before truncation. A retry may replace a
  // partial write or bytes whose fsync/close threw after persisting success.
  const fd = fs.openSync(filename, fs.constants.O_CREAT | fs.constants.O_NOFOLLOW | fs.constants.O_WRONLY, 0o600);
  try { ordinary(fd, STOCK_LIMITS.reportBytes); fs.ftruncateSync(fd, 0); put(fd, bytes); fs.fsyncSync(fd); }
  finally { fs.closeSync(fd); }
}

export function finalizeStockReport(report, failure) {
  if (failure) {
    report.archiveDefinedGeometryKnown = false;
    report.ordinaryFileReallocationValidated = false;
    if (!report.status?.startsWith('blocked-')) report.status = 'blocked-stock-geometry-finalization';
    report.error ??= String(failure?.message ?? failure).slice(0, 2000);
  }
  return Object.assign(report, STOCK_CLOSED_GATES);
}

function stockSummary(report) {
  return '# Stock archive liblp geometry audit\n\n'
    + `Status: ${report.status}.\n\n`
    + `Archive authenticated: ${report.archiveAuthenticated}. Inventory SHA-256: ${report.inventory?.sha256 ?? 'unavailable'}.\n\n`
    + `Transfer: ${report.archiveTransfer?.status ?? 'not-started'}; requests=${report.archiveTransfer?.requests ?? 0}, retries=${report.archiveTransfer?.retries ?? 0}, received bytes=${report.archiveTransfer?.receivedBytes ?? 0}, committed bytes=${report.archiveTransfer?.committedBytes ?? 0}, elapsed ms=${report.archiveTransfer?.elapsedMs ?? 0}.\n\n`
    + `Final integrity evidence: archive/members=${report.integrityEvidence?.archiveAndMembers.status ?? 'not-performed'}, native sources=${report.integrityEvidence?.nativeSources.status ?? 'not-performed'}. False unchanged flags without a completed comparison do not establish mutation.\n\n`
    + `Archive-defined geometry known: ${report.archiveDefinedGeometryKnown}. Selected OTA link, hardware, final allocation and ROM readiness remain false.\n\n`
    + `Ordinary-file candidate reallocation validated: ${report.ordinaryFileReallocationValidated}. This is separate from final device allocation or OTA binding.\n\n`
    + `${report.error ?? ''}\n\n` + report.blockers.slice(0, 16).map(b => `- ${b}`).join('\n') + '\n';
}

export function writeFinalStockOutputs(report, failure, { reportPath, summaryPath,
  writeOutput = replaceFinalOutput, removeOutput = filename => fs.rmSync(filename, { force: true }),
  diagnostic = message => console.error(message) } = {}) {
  let finalFailure = failure;
  const recordFailure = (output, error, attempt) => {
    const message = String(error?.message ?? error).slice(0, 300);
    (report.finalOutputFailures ??= []).push({ output, attempt, message });
    finalFailure ??= new Error(`Final ${output} write failed: ${message}`);
    finalizeStockReport(report, finalFailure);
  };
  const discard = (output, filename) => {
    let removed = false;
    try { removeOutput(filename); removed = true; }
    catch (error) { recordFailure(`${output} removal`, error, 2); }
    const message = `Final ${output} output was not confirmed after two write attempts; ${removed
      ? 'any partial or stale file was removed' : 'a partial or stale file may remain because removal failed'}. Blocked: ${finalFailure.message}`.slice(0, 600);
    try { diagnostic(message); }
    catch (error) { recordFailure(`${output} diagnostic`, error, 2); }
  };
  for (let attempt = 1; attempt <= 2; attempt++) {
    finalizeStockReport(report, finalFailure);
    let summaryWritten = false, reportWritten = false;
    try { writeOutput(summaryPath, stockSummary(report), 16 * 1024); summaryWritten = true; }
    catch (error) { recordFailure('summary', error, attempt); if (attempt === 2) discard('summary', summaryPath); }
    try {
      // Full per-copy tables remain in GitHub evidence. Preserve candidate
      // identities, coverage, control results and output failures in small JSON.
      let json = JSON.stringify(report, null, 2);
      if (Buffer.byteLength(json) > STOCK_LIMITS.reportBytes) {
        report.candidates = report.candidates.map(c => ({ ...c, topologySummaries: 'See bounded GitHub metadata evidence' }));
        json = JSON.stringify(report, null, 2);
      }
      writeOutput(reportPath, json, STOCK_LIMITS.reportBytes); reportWritten = true;
    } catch (error) { recordFailure('report', error, attempt); if (attempt === 2) discard('report', reportPath); }
    if (summaryWritten && reportWritten) break;
  }
  return finalFailure;
}

export function initialStockReport(env) {
  return { schema: 1, run: env.GITHUB_RUN_ID, attempt: env.GITHUB_RUN_ATTEMPT, commit: env.GITHUB_SHA,
    ...STOCK_CLOSED_GATES, source: STOCK_SOURCE, limits: STOCK_LIMITS, sourcePins: STOCK_PINS,
    archiveAuthenticated: false, archiveDefinedGeometryKnown: false, ordinaryFileReallocationValidated: false,
    reallocationInputs: STOCK_REALLOCATION, nativeReaderBuilt: false, nativeReaderExecuted: false,
    sourceFilesUnchanged: false, originalArchiveAndMembersUnchanged: false,
    integrityEvidence: { archiveAndMembers: { status: 'not-performed', reason: 'No complete authenticated archive is available for a final comparison' },
      nativeSources: { status: 'not-performed', reason: 'No complete verified native-source baseline is available for a final comparison' } },
    archiveTransfer: {}, candidates: [], blockers: [
      'Archive-defined geometry does not measure the phone, its hardware variant, runtime alignment or current metadata',
      'Selected recovery OTA binding requires actual component comparison and further build/logical evidence; version strings are insufficient',
      'GPT/LUN placement, final allocation, AVB, first-stage, Binder, VINTF, SELinux and boot remain separate unvalidated requirements',
      'Historical 16 SELinux neverallow failures across eight allows remain unresolved; runtime permissive does not pass them',
    ] };
}

const productionOperations = { io: fs, download, gzipPass, diskSpace, write, exclusive, ordinary, put,
  readOnly, at, preflightSparse, command, checkSources, compiledSources, hashFile, native, copyControls, evidenceSize,
  reallocate: replayStockReallocation };

// The guarded CLI calls this same orchestration. Tests replace I/O boundaries
// with bounded in-memory fixtures; no environment switch enables a local CLI.
export async function auditStockInputs(report, { root, evidence, reports, inputs }, overrides = {}) {
  if (!Object.keys(overrides).length) requireStockRunner(); // Direct default calls retain the CLI's pre-I/O guard.
  const { io, download, gzipPass, diskSpace, write, exclusive, ordinary, put, readOnly, at, preflightSparse,
    command, checkSources, compiledSources, hashFile, native, copyControls, evidenceSize, reallocate, outputOptions } = { ...productionOperations, ...overrides };
  const archive = path.join(inputs, STOCK_SOURCE.filename), originalMembers = [];
  let stage = 'archive-download', failure, sourcesBefore, compileBefore, binaryHash, binary, aosp, build;
  try {
    report.archive = await download(archive, process.env.STOCK_LIBLP_ARCHIVE_SHA256 ?? '', { summary: report.archiveTransfer, evidence }); report.archiveAuthenticated = true;
    stage = 'complete-gzip-tar-inventory';
    const comparisons = [];
    const inventory = await gzipPass(archive, {
      begin: row => row.type === '0' && Object.hasOwn(OTA_COMPONENTS, imageMember(row.name)) ? createHash('sha256') : null,
      data: (row, bytes, hash) => hash?.update(bytes),
      end: (row, hash) => { if (hash) { if (comparisons.length >= 16) throw new Error('Resource blocker: ambiguous component comparison set'); comparisons.push({ name: row.name, bytes: row.bytes, sha256: hash.digest('hex') }); } },
    });
    const inventoryText = inventory.entries.map(row => `${JSON.stringify(row)}\n`).join('');
    if (sha(inventoryText) !== inventory.sha256) throw new Error('Inventory digest internal mismatch');
    write(path.join(evidence, 'inventory.jsonl'), inventoryText, STOCK_LIMITS.inventoryBytes);
    report.inventory = { sha256: inventory.sha256, bytes: Buffer.byteLength(inventoryText), entries: inventory.entries.length,
      tarBytes: inventory.tarBytes, gzipIntegrityVerified: inventory.gzipIntegrityVerified, tarIntegrityVerified: inventory.tarIntegrityVerified,
      endMarkersVerified: inventory.endMarkersVerified, complete: true };
    report.otaBinding = componentBinding(comparisons);
    const selected = selectCandidates(inventory.entries);
    report.selection = { ...selected, splitCandidates: selected.splitCandidates.slice(0, 16), splitCandidateCount: selected.splitCandidates.length };
    report.candidateCoverage = selected.candidates.map(c => ({ member: c.name, bytes: c.bytes, sourceFormat: null,
      nativeReaderCalled: false, status: 'not-inspected', reason: 'Selected member inspection has not completed' }));
    report.aggregateGeometryBlockers = [];
    const blockGeometry = reason => { report.aggregateGeometryBlockers.push(reason); report.blockers.push(reason); };
    if (selected.candidates.length > 1) blockGeometry(`${selected.candidates.length} independent plausible super candidates were selected; no single archive geometry is established`);
    if (selected.splitCandidates.length) blockGeometry(`${selected.splitCandidates.length} split/alternate super candidates remain unresolved; exact names are retained in the GitHub allowlist, and no reconstruction or concatenation is permitted`);
    write(path.join(evidence, 'exact-extraction-allowlist.json'), JSON.stringify(selected, null, 2), STOCK_LIMITS.inventoryBytes);
    if (!selected.candidates.length) {
      report.status = 'blocked-no-supported-serialized-metadata-candidate';
      throw new Error(selected.splitCandidates.length ? 'Only unresolved split/alternate super candidates exist; no reconstruction or concatenation is permitted'
        : 'Complete bounded inventory contains no supported exact monolithic super metadata candidate; geometry remains unknown');
    }
    stage = 'allowlisted-extraction'; diskSpace(root, selected.candidates.reduce((n, c) => n + c.bytes, 0));
    const allow = new Map(selected.candidates.map((row, index) => [row.name, { ...row, filename: path.join(inputs, `member-${index}.img`) }]));
    const extraction = await gzipPass(archive, {
      begin: row => {
        const expected = allow.get(row.name); if (!expected) return null;
        if (row.type !== '0' || row.bytes !== expected.bytes) throw new Error('Exact allowlist identity changed');
        return { expected, fd: exclusive(expected.filename), hash: createHash('sha256'), count: 0 };
      },
      data: (row, bytes, state) => { if (state) { state.count += bytes.length; if (state.count > state.expected.bytes) throw new Error('Extraction ceiling exceeded'); put(state.fd, bytes); state.hash.update(bytes); } },
      end: (row, state) => {
        if (!state) return;
        try { if (ordinary(state.fd).size !== state.expected.bytes || state.count !== state.expected.bytes) throw new Error('Extracted ordinary file length differs'); io.fsyncSync(state.fd); io.fchmodSync(state.fd, 0o400); }
        finally { io.closeSync(state.fd); }
        originalMembers.push({ ...state.expected, sha256: state.hash.digest('hex') });
      },
    });
    if (extraction.sha256 !== inventory.sha256 || originalMembers.length !== allow.size) throw new Error('Second full inventory or extracted member set differs');
    const recognized = [];
    for (const [index, member] of originalMembers.entries()) {
      stage = `classify-member-${index}`;
      const coverage = report.candidateCoverage.find(c => c.member === member.name);
      try {
        const fd = readOnly(member.filename); let prefix;
        try { prefix = at(fd, 0, Math.min(member.bytes, 12288)); } finally { io.closeSync(fd); }
        member.format = classifyImage(prefix, member.bytes);
        coverage.sourceFormat = member.format;
        if (member.format === 'android-sparse') member.sparse = preflightSparse(member.filename);
        if (member.format !== 'unrecognized') recognized.push(member);
        else {
          coverage.status = 'unsupported-signature';
          coverage.reason = `Member ${member.name} has no supported serialized metadata/sparse signature; native inspection was not called and metadata absence is not established`;
          blockGeometry(coverage.reason);
        }
      } catch (error) {
        coverage.status = 'classification-blocked'; coverage.reason = String(error?.message ?? error).slice(0, 1000);
        throw error;
      }
    }
    if (!recognized.length) throw new Error('No genuine serialized metadata format recognized; bounded inventory and member hashes retained');
    stage = 'pinned-native-source-build'; diskSpace(root, 3 * GiB);
    aosp = path.join(root, 'aosp'); io.mkdirSync(aosp);
    for (const [name, pin] of Object.entries(STOCK_PINS).filter(([key]) => key !== 'schema')) {
      const directory = path.join(aosp, name);
      command('git', ['init', '--quiet', directory], root, evidence, `init-${name}`);
      command('git', ['-c', 'credential.helper=', '-c', 'http.version=HTTP/1.1', 'fetch', '--no-tags', '--depth=1', pin.repository, pin.revision], directory, evidence, `fetch-${name}`);
      command('git', ['checkout', '--detach', '--quiet', pin.revision], directory, evidence, `checkout-${name}`);
    }
    sourcesBefore = checkSources(aosp, root, evidence, 'before');
    build = path.join(root, 'build');
    command('cmake', ['-S', harness, '-B', build, '-G', 'Ninja', `-DAOSP_ROOT=${aosp}`, '-DCMAKE_BUILD_TYPE=RelWithDebInfo', '-DCMAKE_C_COMPILER=clang', '-DCMAKE_CXX_COMPILER=clang++'], root, evidence, 'configure');
    compileBefore = compiledSources(build, aosp);
    write(path.join(evidence, 'compiled-sources.json'), JSON.stringify(compileBefore, null, 2));
    command('cmake', ['--build', build, '--parallel', '2'], root, evidence, 'build');
    binary = path.join(build, 'stock-liblp-geometry-audit'); binaryHash = (await hashFile(binary)).sha256;
    report.nativeReaderBuilt = true; report.nativeBinarySha256 = binaryHash;
    command('ldd', [binary], root, evidence, 'shared-providers');
    command('dpkg-query', ['-W', 'clang', 'cmake', 'ninja-build', 'zlib1g-dev'], root, evidence, 'host-packages');
    let normalizedTotal = 0, reallocationTotal = 0;
    for (const [index, member] of recognized.entries()) {
      stage = `native-member-${index}`; let filename = member.filename;
      if (member.format === 'android-sparse') {
        normalizedTotal += member.sparse.expandedBytes;
        if (normalizedTotal > STOCK_LIMITS.normalizedBytes) throw new Error('Resource blocker: aggregate normalized image ceiling exceeded');
        diskSpace(root, member.sparse.expandedBytes);
        filename = path.join(inputs, `normalized-${index}.img`);
        const decode = native(binary, ['decode', member.filename, filename], root, evidence, `decode-${index}`);
        const normalized = await hashFile(filename, STOCK_LIMITS.normalizedBytes, true);
        if (!decode.decoded || normalized.bytes !== member.sparse.expandedBytes) throw new Error('Pinned libsparse decoded length differs');
        if (member.sparse.imageChecksum && normalized.crc32 !== member.sparse.imageChecksum) throw new Error('Sparse header image checksum differs from actual normalized bytes');
        member.normalized = { filename, ...normalized, decoder: 'unchanged pinned AOSP libsparse sparse_file_import(crc=true)/sparse_file_write' };
        originalMembers.push({ filename, bytes: normalized.bytes, sha256: normalized.sha256, normalizedOnly: true });
      }
      const coverage = report.candidateCoverage.find(c => c.member === member.name);
      coverage.nativeReaderCalled = true;
      let decoded;
      try { decoded = validateDecodedReport(native(binary, ['inspect', filename], root, evidence, `inspect-${index}`)); }
      catch (error) {
        coverage.status = 'native-result-blocked'; coverage.reason = String(error?.message ?? error).slice(0, 1000);
        throw error;
      }
      report.nativeReaderExecuted = true;
      coverage.status = 'native-evidence-incomplete';
      coverage.reason = 'Native read completed; independent topology and controls have not completed';
      const views = decoded.geometryViews ?? [], topology = [];
      const originalFd = readOnly(filename);
      try {
        for (const view of views) for (const copy of view.copies ?? []) if (copy.liblpAccepted) {
          try {
            const g = decoded.geometryCopies.find(g => g.copy === view.copy);
            const geometry = at(originalFd, g.offsetBytes, 4096);
            const blob = at(originalFd, copy.offsetBytes, copy.metadata.header.headerBytes + copy.metadata.header.tablesBytes);
            const independent = verifySerializedChecksums(geometry, blob);
            if (independent.serializedSha256 !== copy.serializedSha256) throw new Error('Actual native metadata bytes differ from independent input digest');
            copy.auditValidation = { ...validateTopology(copy.metadata), ...independent }; topology.push(copy.auditValidation);
          }
          catch (error) { copy.auditValidation = { independentAuditChecksPassed: false, error: error.message }; report.blockers.push(`Member ${member.name}, ${view.copy}/${copy.copy} slot ${copy.slot}: ${error.message}`); }
        }
      } finally { io.closeSync(originalFd); }
      const normalReads = [];
      if (decoded.format === 'raw-super' && decoded.geometryCopiesAgree && views.length) {
        for (let slot = 0; slot < Math.min(2, views[0].geometry.metadataSlots); slot++) normalReads.push(native(binary, ['read-slot', filename, String(slot)], root, evidence, `member-${index}-normal-slot-${slot}`));
      }
      const controls = copyControls(binary, filename, decoded, root, evidence, `member-${index}`);
      const nativeText = JSON.stringify({ ...decoded, normalReads, copyControls: controls }, null, 2);
      const nativeName = `metadata-${index}.json`; write(path.join(evidence, nativeName), nativeText, STOCK_LIMITS.nativeOutputBytes);
      const copies = views.flatMap(v => (v.copies ?? []).map(c => ({ geometryCopy: v.copy, slot: c.slot, copy: c.copy, offsetBytes: c.offsetBytes,
        safetyPreflightPassed: c.safetyPreflightPassed, liblpCalled: c.liblpCalled, liblpAccepted: c.liblpAccepted,
        serializedSha256: c.serializedSha256, auditChecksPassed: c.auditValidation?.independentAuditChecksPassed ?? false })));
      const allCopiesValid = copies.length > 0 && copies.every(c => c.liblpAccepted && c.auditChecksPassed);
      const memoryControlsPassed = decoded.memoryControls && Object.values(decoded.memoryControls).every(v => v === true);
      const archiveEvidenceValid = decoded.serializedMetadataRead === true && allCopiesValid && memoryControlsPassed
        && (decoded.format === 'compact-liblp' && decoded.compactImageLengthMatchesSerialized === true || decoded.geometryCopiesAgree === true && controls.executed
          && decoded.rawImageLengthMatchesBackingDevice === true && normalReads.length > 0 && normalReads.every(r => r.readerCalled && !r.safetyBlocked && r.readSucceeded));
      report.candidates.push({ member: member.name, bytes: member.bytes, sha256: member.sha256, sourceFormat: member.format,
        normalized: member.normalized ? { bytes: member.normalized.bytes, sha256: member.normalized.sha256 } : null,
        decodedFormat: decoded.format, geometryCopies: decoded.geometryCopies, geometryCopiesAgree: decoded.geometryCopiesAgree,
        metadataCopies: copies, geometry: views[0]?.geometry ?? null, topologySummaries: topology.map(t => ({ partitions: t.partitions, groups: t.groups })),
        memoryControls: decoded.memoryControls ?? null, copyControlsPassed: controls.executed, archiveEvidenceValid,
        evidence: { filename: nativeName, bytes: Buffer.byteLength(nativeText), sha256: sha(nativeText) },
        compactScope: decoded.format === 'compact-liblp' ? 'One compact serialized table; full raw slots/copies and allocated payload extents are not established' : null });
      coverage.status = archiveEvidenceValid ? 'native-evidence-valid' : 'native-evidence-incomplete';
      coverage.reason = archiveEvidenceValid ? null : 'Original member did not satisfy all bounded native read/topology/control requirements';
      if (!archiveEvidenceValid) report.blockers.push(`Original member ${member.name} did not satisfy all bounded native read/topology/control requirements`);
      const candidate = report.candidates[report.candidates.length - 1];
      candidate.reallocation = { ordinaryFileReallocationValidated: false, reason: 'Complete original-copy/topology/control evidence is required before replay' };
      if (archiveEvidenceValid) {
        stage = `candidate-reallocation-member-${index}`;
        const maximumReplayBytes = views.reduce((sum, view) => sum
          + view.copies.filter(c => c.liblpAccepted).length * (4096 + view.geometry.metadataMaxBytes), 0);
        if (maximumReplayBytes > STOCK_LIMITS.reallocationBytes - reallocationTotal) throw new Error('Resource blocker: conservative compact replay reservation exceeds remaining aggregate output ceiling');
        diskSpace(root, maximumReplayBytes);
        candidate.reallocation = await reallocate(binary, filename, decoded, root, evidence, index, { native, readOnly, ordinary, at, io, write });
        if (candidate.reallocation.ordinaryFileReallocationValidated !== true || !uint(candidate.reallocation.ordinaryFileBytes)
          || (reallocationTotal += candidate.reallocation.ordinaryFileBytes) > STOCK_LIMITS.reallocationBytes) throw new Error('Complete replay results within aggregate ordinary-file output ceiling required');
      }
    }
    report.archiveDefinedGeometryKnown = report.aggregateGeometryBlockers.length === 0 && selected.candidates.length === 1
      && report.candidates.length === selected.candidates.length && report.candidates[0].archiveEvidenceValid;
    report.ordinaryFileReallocationValidated = report.archiveDefinedGeometryKnown && report.candidates.every(c => c.reallocation.ordinaryFileReallocationValidated);
    report.status = report.archiveDefinedGeometryKnown ? 'archive-defined-geometry-read-selected-ota-and-hardware-unvalidated' : 'blocked-incomplete-serialized-metadata-evidence';
  } catch (error) {
    failure = error; report.status ??= 'blocked-stock-geometry-audit'; report.blockedAtStage = stage; report.error = error.message.slice(0, 2000);
  } finally {
    stage = 'final-input-source-integrity';
    if (report.archiveAuthenticated) {
      try {
        report.integrityEvidence.archiveAndMembers = { status: 'incomplete', reason: 'Final ordinary archive/member hash comparison started' };
        const after = await hashFile(archive, STOCK_SOURCE.bytes); validateArchiveIdentity(after, report.archive.sha256);
        for (const member of originalMembers) {
          const afterMember = await hashFile(member.filename);
          if (afterMember.bytes !== member.bytes || afterMember.sha256 !== member.sha256) throw new Error('Original archive/member changed after inspection');
        }
        report.originalArchiveAndMembersUnchanged = true;
        report.integrityEvidence.archiveAndMembers = { status: 'unchanged', comparedMembers: originalMembers.length };
      } catch (error) {
        failure ??= error; report.integrityError = String(error?.message ?? error).slice(0, 1000);
        report.originalArchiveAndMembersUnchanged = false;
        report.integrityEvidence.archiveAndMembers = { status: 'comparison-failed', reason: report.integrityError,
          scope: 'A failed or incomplete comparison alone does not establish actual input mutation' };
      }
    }
    if (sourcesBefore) {
      try {
        report.integrityEvidence.nativeSources = { status: 'incomplete', reason: 'Final native-source/compile/binary comparison started' };
        const after = checkSources(aosp, root, evidence, 'after');
        report.sourceFilesUnchanged = JSON.stringify(after) === JSON.stringify(sourcesBefore)
          && (!compileBefore || JSON.stringify(compiledSources(build, aosp)) === JSON.stringify(compileBefore))
          && (!binaryHash || (await hashFile(binary)).sha256 === binaryHash);
        if (!report.sourceFilesUnchanged) throw new Error('Pinned native source, compile input or binary changed');
        write(path.join(evidence, 'verified-source-pins.json'), JSON.stringify(after, null, 2));
        report.integrityEvidence.nativeSources = { status: 'unchanged' };
      } catch (error) {
        failure ??= error; report.integrityError ??= String(error?.message ?? error).slice(0, 1000);
        report.sourceFilesUnchanged = false;
        report.integrityEvidence.nativeSources = { status: 'comparison-failed', reason: String(error?.message ?? error).slice(0, 1000),
          scope: 'A failed or incomplete comparison alone does not establish actual source mutation' };
      }
    }
    report.extractedMembers = originalMembers.filter(m => !m.normalizedOnly).map(m => ({ name: m.name, bytes: m.bytes, sha256: m.sha256, format: m.format ?? null }));
    if (failure || !report.originalArchiveAndMembersUnchanged || report.nativeReaderExecuted && !report.sourceFilesUnchanged) {
      report.archiveDefinedGeometryKnown = false; report.ordinaryFileReallocationValidated = false;
    }
    try { report.githubEvidenceBytes = evidenceSize(evidence); }
    catch (error) { failure ??= error; report.error ??= error.message; report.archiveDefinedGeometryKnown = false; }
    if (failure && report.status === 'archive-defined-geometry-read-selected-ota-and-hardware-unvalidated') report.status = 'blocked-final-integrity-or-resource-check';
    failure = writeFinalStockOutputs(report, failure, { reportPath: path.join(reports, 'stock-liblp-geometry-audit.json'),
      summaryPath: path.join(reports, 'summary.md'), ...outputOptions });
  }
  if (failure) throw failure;
  if (!report.archiveDefinedGeometryKnown) throw new Error('Stock geometry evidence remains blocked; read the bounded report');
  if (!report.ordinaryFileReallocationValidated) throw new Error('Candidate ordinary-file reallocation remains blocked; read the bounded report');
  return report;
}

export async function main() {
  requireStockRunner(); // No local CLI mode; this precedes directories/network/tools.
  canonical(project); canonical(process.env.RUNNER_TEMP);
  const root = path.join(process.env.RUNNER_TEMP, `stock-liblp-geometry-audit-${process.env.GITHUB_RUN_ID}-${process.env.GITHUB_RUN_ATTEMPT}`);
  fs.mkdirSync(root, { mode: 0o700 }); canonical(root);
  process.env.STOCK_LIBLP_AUDIT_ROOT = root;
  const evidence = path.join(root, 'evidence'), reports = path.join(root, 'reports'), inputs = path.join(root, 'inputs');
  for (const directory of [evidence, reports, inputs]) fs.mkdirSync(directory, { mode: 0o700 });
  return auditStockInputs(initialStockReport(process.env), { root, evidence, reports, inputs });
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch(error => { console.error(error.message); process.exitCode = 1; });
}
