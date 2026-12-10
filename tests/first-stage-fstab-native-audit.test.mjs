import test from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import os from 'node:os';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  CLOSED_GATES,
  HISTORICAL_NEVERALLOW_BASELINE,
  authenticate,
  createIncludeDirectories,
  digest,
  fetchBounded,
  FAILURE_DIAGNOSTIC_MAX_BYTES,
  formatFailureDiagnostic,
  gitBlobId,
  gitTreeId,
  makeFixtures,
  requireHosted,
  SECCOMP_CONTROL_INPUT,
  summarizeNativeBuildFailure,
  validateFixtureResult,
  validateNativeResult,
  validatePins,
  validateProject,
  writePairVerifiedOutput,
  verifyTree,
} from '../scripts/first-stage-fstab-native-audit.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const env = { GITHUB_ACTIONS: 'true', GITHUB_REPOSITORY: 'lyanteo/vayu-miui-a10', RUNNER_ENVIRONMENT: 'github-hosted', RUNNER_OS: 'Linux', RUNNER_ARCH: 'X64', GITHUB_WORKSPACE: '/home/runner/work/vayu-miui-a10/vayu-miui-a10', RUNNER_TEMP: '/home/runner/work/_temp', GITHUB_RUN_ID: '1', GITHUB_RUN_ATTEMPT: '1', GITHUB_SHA: 'a'.repeat(40) };

const sourceUrl = 'https://android.googlesource.com/platform/system/core/+/fixed?format=TEXT';
const noRetryPause = async () => assert.fail('permanent source failure must not pause');

test('pinned source retries the transient HTTP allowlist at most three times with exact bytes and fixed backoff', async () => {
  const expected = Buffer.from([0, 255, 13, 10, 128]);
  for (const status of [429, 500, 502, 503, 504]) {
    let calls = 0, cancelled = 0; const pauses = [], signals = new Set();
    const result = await fetchBounded(sourceUrl, expected.length, { fetchImpl: async (requested, options) => {
      assert.equal(requested, sourceUrl); assert.equal(options.redirect, 'error'); assert.ok(options.signal instanceof AbortSignal);
      signals.add(options.signal); calls++;
      if (calls === 3) return new Response(expected);
      return new Response(new ReadableStream({ cancel() { cancelled++; } }), { status });
    }, pause: async ms => { pauses.push(ms); assert.equal(cancelled, pauses.length); } });
    assert.deepEqual(result, expected); assert.equal(calls, 3); assert.equal(signals.size, 3);
    assert.equal(cancelled, 2); assert.deepEqual(pauses, [1000, 2000]);
  }
});

test('permanent HTTP statuses, redirects and missing bodies stay permanent even if cancellation fails transiently', async () => {
  for (const status of [204, 300, 301, 302, 307, 308, 400, 401, 403, 404, 408, 410, 501, 505]) {
    let calls = 0, cancelled = 0;
    await assert.rejects(fetchBounded(sourceUrl, 32, { fetchImpl: async () => {
      calls++;
      return new Response(status === 204 ? null : new ReadableStream({ cancel() {
        cancelled++; throw new DOMException('cleanup timeout', 'TimeoutError');
      } }), { status });
    }, pause: noRetryPause }), new RegExp(`Pinned source request failed: ${status}$`));
    assert.equal(calls, 1); assert.equal(cancelled, status === 204 ? 0 : 1);
  }
});

test('an unsettled error-body cancellation cannot stall a transient HTTP retry', async () => {
  let calls = 0, cancelled = 0; const pauses = [];
  const result = await fetchBounded(sourceUrl, 32, { fetchImpl: async () => {
    calls++;
    return calls === 1 ? new Response(new ReadableStream({ cancel() {
      cancelled++; return new Promise(() => {});
    } }), { status: 503 }) : new Response('fresh source');
  }, pause: async ms => pauses.push(ms) });
  assert.equal(result.toString(), 'fresh source'); assert.equal(calls, 2); assert.equal(cancelled, 1);
  assert.deepEqual(pauses, [1000]);
});

test('transport retries cover explicit transient codes and timeout names without matching error text', async () => {
  const errors = [new DOMException('request timeout', 'TimeoutError'), new DOMException('request aborted', 'AbortError'),
    ...['ECONNRESET', 'ETIMEDOUT', 'EAI_AGAIN', 'UND_ERR_SOCKET', 'UND_ERR_CONNECT_TIMEOUT',
      'UND_ERR_HEADERS_TIMEOUT', 'UND_ERR_BODY_TIMEOUT'].map(code => Object.assign(new Error('transport failure'), { code })),
    new TypeError('fetch failed', { cause: Object.assign(new Error('socket closed'), { code: 'ECONNRESET' }) })];
  for (const error of errors) {
    let calls = 0; const pauses = [];
    const result = await fetchBounded(sourceUrl, 32, { fetchImpl: async () => {
      if (++calls === 1) throw error;
      return new Response('fresh source');
    }, pause: async ms => pauses.push(ms) });
    assert.equal(result.toString(), 'fresh source'); assert.equal(calls, 2); assert.deepEqual(pauses, [1000]);
  }
});

test('permanent TLS, DNS, redirect, protocol and unclassified errors are never retried', async () => {
  const errors = [new TypeError('fetch failed'), new Error('TimeoutError ECONNRESET in text only'),
    new TypeError('fetch failed', { cause: new Error('unexpected redirect') }),
    ...['ERR_TLS_CERT_ALTNAME_INVALID', 'CERT_HAS_EXPIRED', 'ENOTFOUND', 'ECONNREFUSED',
      'UND_ERR_RES_CONTENT_LENGTH_MISMATCH', 'UND_ERR_INVALID_ARG'].map(code =>
      new TypeError('fetch failed', { cause: Object.assign(new Error('permanent transport failure'), { code }) }))];
  for (const error of errors) {
    let calls = 0;
    await assert.rejects(fetchBounded(sourceUrl, 32, { fetchImpl: async () => { calls++; throw error; },
      pause: noRetryPause }), observed => observed === error);
    assert.equal(calls, 1);
  }
});

test('transient stream failures discard partial bytes before fetching a fresh response', async () => {
  const expected = Buffer.from([255, 0, 10, 13]);
  for (const code of ['ECONNRESET', 'UND_ERR_SOCKET', 'UND_ERR_BODY_TIMEOUT']) {
    let calls = 0, pulls = 0; const pauses = [];
    const result = await fetchBounded(sourceUrl, 32, { fetchImpl: async () => {
      if (++calls > 1) return new Response(expected);
      return new Response(new ReadableStream({ pull(controller) {
        if (++pulls === 1) controller.enqueue(Buffer.from('discard partial'));
        else controller.error(new TypeError('stream failed', { cause: Object.assign(new Error('socket'), { code }) }));
      } }));
    }, pause: async ms => pauses.push(ms) });
    assert.deepEqual(result, expected); assert.equal(calls, 2); assert.equal(pulls, 2); assert.deepEqual(pauses, [1000]);
  }
});

test('stream protocol and size failures never retry and cancellation cannot replace the size error', async () => {
  const protocolError = new TypeError('bad content length', { cause: { code: 'UND_ERR_RES_CONTENT_LENGTH_MISMATCH' } });
  let calls = 0;
  await assert.rejects(fetchBounded(sourceUrl, 32, { fetchImpl: async () => {
    calls++; return new Response(new ReadableStream({ start(controller) { controller.error(protocolError); } }));
  }, pause: noRetryPause }), observed => observed === protocolError);
  assert.equal(calls, 1);
  for (const chunks of [[Buffer.from('four')], [Buffer.from('ab'), Buffer.from('cd')]]) {
    let sizeCalls = 0, cancelled = 0, index = 0;
    await assert.rejects(fetchBounded(sourceUrl, 3, { fetchImpl: async () => {
      sizeCalls++; return new Response(new ReadableStream({
        pull(controller) { if (index < chunks.length) controller.enqueue(chunks[index++]); },
        cancel() { cancelled++; throw new DOMException('cleanup timed out', 'TimeoutError'); },
      }));
    }, pause: noRetryPause }), /Source response budget exhausted/);
    assert.equal(sizeCalls, 1); assert.equal(cancelled, 1);
  }
  assert.deepEqual(await fetchBounded(sourceUrl, 3, { fetchImpl: async () => new Response(Buffer.from([0, 255, 10])),
    pause: noRetryPause }), Buffer.from([0, 255, 10]));
});

test('unsettled stream cancellation cannot hold a permanent size or deadline failure open', async () => {
  for (const kind of ['size', 'deadline']) {
    let calls = 0, cancelled = 0, clock = 0;
    await assert.rejects(fetchBounded(sourceUrl, kind === 'size' ? 3 : 32, { now: () => clock, fetchImpl: async () => {
      calls++;
      return new Response(new ReadableStream({
        pull(controller) { controller.enqueue(Buffer.from('four')); if (kind === 'deadline') clock = 65000; },
        cancel() { cancelled++; return new Promise(() => {}); },
      }));
    }, pause: noRetryPause }), kind === 'size' ? /Source response budget exhausted/ : /Pinned source request deadline exhausted/);
    assert.equal(calls, 1); assert.equal(cancelled, 1);
  }
});

test('the per-attempt signal aborts both pending fetch and body reads with a fresh timeout for each retry', async t => {
  let clock = 0, calls = 0; const timers = [], durations = [], pauses = [];
  t.mock.method(AbortSignal, 'timeout', milliseconds => {
    const controller = new AbortController(); timers.push(controller); durations.push(milliseconds); return controller.signal;
  });
  const result = await fetchBounded(sourceUrl, 32, { now: () => clock, fetchImpl: async (_url, { signal }) => {
    calls++; const timer = timers.at(-1);
    assert.equal(timer.signal, signal);
    const timeout = () => { clock += 20000; timer.abort(new DOMException('request timed out', 'TimeoutError')); };
    if (calls === 1) return new Promise((_resolve, reject) => {
      signal.addEventListener('abort', () => reject(signal.reason), { once: true }); queueMicrotask(timeout);
    });
    if (calls === 2) {
      let sent = false;
      return new Response(new ReadableStream({
        start(controller) { signal.addEventListener('abort', () => controller.error(signal.reason), { once: true }); },
        pull(controller) { if (!sent) { sent = true; controller.enqueue(Buffer.from('discard partial')); } else timeout(); },
      }));
    }
    return new Response('fresh source');
  }, pause: async ms => { pauses.push(ms); clock += ms; } });
  assert.equal(result.toString(), 'fresh source'); assert.equal(calls, 3); assert.equal(clock, 43000);
  assert.deepEqual(durations, [20000, 20000, 20000]); assert.deepEqual(pauses, [1000, 2000]);
  assert.deepEqual(timers.map(timer => timer.signal.aborted), [true, true, false]);
});

test('the 65-second deadline rejects late headers, chunks and stream completion without another request', async () => {
  for (const stage of ['headers', 'chunk', 'end']) {
    let clock = 0, calls = 0, cancelled = 0;
    await assert.rejects(fetchBounded(sourceUrl, 32, { now: () => clock, fetchImpl: async () => {
      calls++; if (stage === 'headers') clock = 65000;
      return { ok: true, body: { async *values({ preventCancel }) {
        assert.equal(preventCancel, true);
        yield Buffer.from('first');
        clock = 65000;
        if (stage === 'chunk') yield Buffer.from('late');
      }, async cancel() { cancelled++; } } };
    }, pause: noRetryPause }), /Pinned source request deadline exhausted/);
    assert.equal(calls, 1); assert.equal(cancelled, 1);
  }
});

test('retry deadlines include backoff and scheduler overrun without starting a late request', async () => {
  for (const overrunDuringPause of [false, true]) {
    let clock = 0, calls = 0; const pauses = [];
    await assert.rejects(fetchBounded(sourceUrl, 32, { now: () => clock, fetchImpl: async () => {
      calls++; if (!overrunDuringPause) clock = 64000;
      return new Response('unavailable', { status: 503 });
    }, pause: async ms => { pauses.push(ms); clock = 65000; } }), /Pinned source request deadline exhausted/);
    assert.equal(calls, 1); assert.deepEqual(pauses, overrunDuringPause ? [1000] : []);
  }
});

test('remaining deadline clips the attempt timeout and fractional monotonic milliseconds stay valid', async t => {
  let clock = 0, calls = 0; const durations = [], pauses = [];
  t.mock.method(AbortSignal, 'timeout', milliseconds => { durations.push(milliseconds); return new AbortController().signal; });
  const result = await fetchBounded(sourceUrl, 32, { now: () => clock, fetchImpl: async () => {
    calls++;
    if (calls < 3) { clock += 20000; return new Response('unavailable', { status: 503 }); }
    return new Response('within deadline');
  }, pause: async ms => { pauses.push(ms); clock = pauses.length === 1 ? clock + ms : 64999.5; } });
  assert.equal(result.toString(), 'within deadline'); assert.equal(calls, 3);
  assert.deepEqual(durations, [20000, 20000, 1]); assert.deepEqual(pauses, [1000, 2000]);
});

test('the third transient failure is final for HTTP, request timeouts and body socket failures', async () => {
  for (const kind of ['http', 'timeout', 'stream']) {
    let calls = 0; const pauses = [], errors = [];
    await assert.rejects(fetchBounded(sourceUrl, 32, { fetchImpl: async () => {
      calls++; assert.ok(calls <= 3);
      if (kind === 'http') return new Response('unavailable', { status: 503 });
      const error = kind === 'timeout' ? new DOMException(`timeout ${calls}`, 'TimeoutError')
        : Object.assign(new Error(`socket ${calls}`), { code: 'UND_ERR_SOCKET' });
      errors.push(error);
      if (kind === 'timeout') throw error;
      return new Response(new ReadableStream({ start(controller) { controller.error(error); } }));
    }, pause: async ms => pauses.push(ms) }), error => kind === 'http'
      ? error.message === 'Pinned source request failed: 503' : error === errors[2]);
    assert.equal(calls, 3); assert.deepEqual(pauses, [1000, 2000]);
  }
});

test('source endpoint and byte-budget guards reject before fetching or pausing', async () => {
  const options = { fetchImpl: async () => assert.fail('invalid source must not be fetched'), pause: noRetryPause };
  for (const endpoint of ['https://other.example/source', 'http://android.googlesource.com/source',
    'https://android.googlesource.com.other.example/source', 'https://user@android.googlesource.com/source',
    'https://user:secret@android.googlesource.com/source']) await assert.rejects(fetchBounded(endpoint, 32, options), /endpoint/);
  for (const maximum of [0, -1, 1.5, NaN, Infinity, 2 * 1024 ** 2 + 1]) {
    await assert.rejects(fetchBounded(sourceUrl, maximum, options), /budget/);
  }
});

test('successful transport bytes still require exact length, SHA-256 and Git blob identity without refetching', async () => {
  const bytes = Buffer.from('pinned synthetic source\n'), pin = { bytes: bytes.length, sha256: digest(bytes), gitBlob: gitBlobId(bytes) };
  authenticate(bytes, pin, 'synthetic');
  for (const [field, value, message] of [['bytes', bytes.length + 1, /length\/SHA-256 mismatch/],
    ['sha256', '0'.repeat(64), /length\/SHA-256 mismatch/], ['gitBlob', '0'.repeat(40), /Git blob mismatch/]]) {
    let calls = 0;
    await assert.rejects(fetchBounded(sourceUrl, 32, { fetchImpl: async () => { calls++; return new Response(bytes); },
      pause: noRetryPause }).then(result => authenticate(result, { ...pin, [field]: value }, 'synthetic')), message);
    assert.equal(calls, 1);
  }
});

test('native parser audit refuses local, phone, foreign and noncanonical runner contexts', () => {
  requireHosted(env, 'linux', 'x64', env.GITHUB_WORKSPACE);
  for (const [key, value] of [['GITHUB_ACTIONS', 'false'], ['GITHUB_REPOSITORY', 'other/repo'], ['RUNNER_ENVIRONMENT', 'self-hosted'], ['RUNNER_OS', 'Android'], ['RUNNER_ARCH', 'ARM64'], ['GITHUB_WORKSPACE', `${env.GITHUB_WORKSPACE}/.`], ['RUNNER_TEMP', '/tmp'], ['GITHUB_SHA', 'main']]) {
    assert.throws(() => requireHosted({ ...env, [key]: value }, 'linux', 'x64', env.GITHUB_WORKSPACE));
  }
  assert.throws(() => requireHosted(env, 'android', 'arm64', env.GITHUB_WORKSPACE));
});

test('fixture identities are deterministic and bounded', () => {
  const fixtures = makeFixtures();
  assert.deepEqual(Object.keys(fixtures), ['valid-ordinary-flags-and-order', 'encryption-and-metadata-fields', 'missing-fs-manager-column',
    'slot-selection-stub-rejects-boundary', 'comment-only-no-entries', 'percent-zram-host-query-blocked']);
  const hashes = Object.fromEntries(Object.entries(fixtures).map(([id, bytes]) => [id, digest(bytes)]));
  assert.deepEqual(hashes, {
    'valid-ordinary-flags-and-order': '42d31ae517d70e6a77737a1a9944b203489feda80b9b9b653f3ca964c8287db2',
    'encryption-and-metadata-fields': 'adc7275cfe4f033f845048e24cf76c41762710d84f1b737f1d820035a5d53a4e',
    'missing-fs-manager-column': '93d6fe891984216de0ccc0c52e8c554020b46e5c67fb3c6f406640512673d673',
    'slot-selection-stub-rejects-boundary': '3b051f881cbd35687f07ba41fde0bdccc357f6a3b188f449be812a361f755fe9',
    'comment-only-no-entries': '4805e457bd3dd3c97e33375ce99813b5394146680cd81208cd63c039f3e31a9d',
    'percent-zram-host-query-blocked': '7698a5de0de1737adc33007032f32cdab032942fb56947a17dc3ff688a42591b',
  });
  assert.ok(fixtures['valid-ordinary-flags-and-order'].length < 65536);
  assert.ok(fixtures['valid-ordinary-flags-and-order'].includes(Buffer.from('first_stage_mount')));
  assert.ok(fixtures['encryption-and-metadata-fields'].includes(Buffer.from('forceencrypt=/metadata')));
});

test('native result verifier rejects altered metadata, stderr and output shape', () => {
  const valid = { status: 0, signal: null, stderr: '', stdout: JSON.stringify({ schema: 1, sandbox: true, ok: true, entryCount: 0, entries: [] }) + '\n' };
  const expected = { id: 'empty-native-fixture', ok: true, entries: [], stderr: '' };
  assert.equal(validateNativeResult(valid, expected).entryCount, 0);
  const extraField = { ...valid, stdout: JSON.stringify({ schema: 1, sandbox: true, ok: true, entryCount: 0, entries: [], unexpected: true }) + '\n' };
  const mismatch = { ...valid, stdout: JSON.stringify({ schema: 1, sandbox: true, ok: true, entryCount: 1, entries: [{}] }) + '\n' };
  for (const mutate of [x => ({ ...x, stderr: 'unexpected' }), x => ({ ...x, status: 1 }), x => ({ ...x, stdout: '{}' }), x => ({ ...x, signal: 'SIGSYS' }), () => extraField, () => mismatch]) assert.throws(() => validateNativeResult(mutate(valid), expected));
  const blocked = { status: 2, signal: null, stderr: 'host query blocked\n', stdout: '' };
  assert.equal(validateNativeResult(blocked, { id: 'boundary', boundary: true, stderr: 'host query blocked\n' }).boundary, 'host-sysconf-rejected');
  assert.throws(() => validateNativeResult({ ...blocked, stdout: '{}\n' }, { id: 'boundary', boundary: true, stderr: 'host query blocked\n' }));
});

test('real rejection fixtures require one complete error line and exact native process and parser metadata', () => {
  for (const [id, message] of [
    ['missing-fs-manager-column', 'Error parsing fs_mgr_options'],
    ['slot-selection-stub-rejects-boundary', 'Error updating for slotselect'],
    ['comment-only-no-entries', 'No entries found in fstab'],
  ]) {
    const result = { status: 0, signal: null, stderr: `${message}\n`,
      stdout: JSON.stringify({ schema: 1, sandbox: true, ok: false, entryCount: 0, entries: [] }) + '\n' };
    assert.equal(validateFixtureResult(id, result).ok, false);
    for (const stderr of [message, `${message}\n\n`, `different error\n`, '']) {
      assert.throws(() => validateFixtureResult(id, { ...result, stderr }), /metadata\/stderr differs/);
    }
    for (const change of [{ status: 2 }, { signal: 'SIGSYS' }, { error: { code: 'ETIMEDOUT' } },
      { stdout: result.stdout.replace('"ok":false', '"ok":true') },
      { stdout: result.stdout.replace('"entryCount":0', '"entryCount":1') }]) {
      assert.throws(() => validateFixtureResult(id, { ...result, ...change }));
    }
  }
  assert.throws(() => validateFixtureResult('unknown-fixture', {}), /Known native parser fixture required/);
});

test('host logging adapters end each unchanged parser log statement at temporary destruction', () => {
  const backend = fs.readFileSync(path.join(root, 'compat/first-stage-fstab-native-audit/backend.h'), 'utf8');
  assert.match(backend, /std::ostream& stream\(\)\s*\{\s*return std::cerr;\s*\}/);
  assert.match(backend, /~NativeAuditLogLine\(\)\s*\{\s*std::cerr << '\\n';\s*\}/);
  for (const macro of ['LWARNING', 'LERROR', 'PERROR']) {
    assert.ok(backend.includes(`#define ${macro} ::NativeAuditLogLine().stream()`));
  }
  assert.doesNotMatch(backend, /#define (?:LWARNING|LERROR|PERROR) std::cerr/);
});

test('native parser flag observations require JSON booleans and the C++ harness emits them', () => {
  const flags = { wait: true, check: false, firstStageMount: false, logical: false, avb: false, formattable: false,
    crypt: false, forceCrypt: false, forceFdeOrFbe: false, fileEncryption: false, slotSelect: false, slotSelectOther: false,
    quota: false, lateMount: false, noFail: false };
  const entry = { source: '/dev/block/synthetic', mountPoint: '/synthetic', fsType: 'ext4', mountFlags: 0, fsOptions: '',
    logicalName: '', keyLoc: '', metadataKeyDir: '', metadataEncryption: '', encryptionOptions: '', vbmetaPartition: '',
    avbKeys: '', length: 0, reservedSize: 0, zramSize: 0, flags };
  const observation = { schema: 1, sandbox: true, ok: true, entryCount: 1, entries: [entry] };
  const expected = { id: 'boolean-flag-contract', ok: true, entries: [entry], stderr: '' };
  assert.deepEqual(validateNativeResult({ status: 0, signal: null, stderr: '', stdout: JSON.stringify(observation) + '\n' }, expected), observation);
  const numericFlag = structuredClone(observation); numericFlag.entries[0].flags.wait = 1;
  assert.throws(() => validateNativeResult({ status: 0, signal: null, stderr: '', stdout: JSON.stringify(numericFlag) + '\n' }, expected));

  const harness = fs.readFileSync(path.join(root, 'compat/first-stage-fstab-native-audit/harness.cpp'), 'utf8');
  assert.match(harness, /const char\* json_bool\(bool value\)\s*\{\s*return value \? "true" : "false";\s*\}/);
  for (const [field, native] of [['wait', 'wait'], ['check', 'check'], ['firstStageMount', 'first_stage_mount'], ['logical', 'logical'],
    ['avb', 'avb'], ['formattable', 'formattable'], ['crypt', 'crypt'], ['forceCrypt', 'force_crypt'],
    ['forceFdeOrFbe', 'force_fde_or_fbe'], ['fileEncryption', 'file_encryption'], ['slotSelect', 'slot_select'],
    ['slotSelectOther', 'slot_select_other'], ['quota', 'quota'], ['lateMount', 'late_mount'], ['noFail', 'no_fail']]) {
    assert.ok(harness.includes(`\\"${field}\\":`), `${field} JSON key must be serialized`);
    assert.ok(harness.includes(`json_bool(flags.${native})`), `${field} must use JSON boolean serialization`);
  }
});

test('fresh private work staging creates include parents before nested headers', () => {
  const scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'first-stage-fstab-native-staging-'));
  try {
    createIncludeDirectories(scratch);
    for (const relative of ['include', 'include/android-base', 'include/fstab']) {
      const stat = fs.lstatSync(path.join(scratch, relative));
      assert.equal(stat.isDirectory(), true, relative);
      assert.equal(stat.isSymbolicLink(), false, relative);
    }
  } finally {
    for (const relative of ['include/android-base', 'include/fstab', 'include']) {
      try { fs.rmdirSync(path.join(scratch, relative)); } catch (error) { if (error.code !== 'ENOENT') throw error; }
    }
    fs.rmdirSync(scratch);
  }
});

test('verified-pair output marker is restricted to an ordinary hosted runner command file', () => {
  const scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'first-stage-fstab-native-output-'));
  const commandDirectory = path.join(scratch, '_runner_file_commands');
  fs.mkdirSync(commandDirectory, { mode: 0o700 });
  const outputPath = path.join(commandDirectory, 'set_output_test');
  fs.writeFileSync(outputPath, 'existing=value\n', { mode: 0o600, flag: 'wx' });
  try {
    writePairVerifiedOutput(outputPath, scratch);
    assert.equal(fs.readFileSync(outputPath, 'utf8'), 'existing=value\npair_verified=true\n');
    assert.throws(() => writePairVerifiedOutput(path.join(scratch, 'set_output_wrong'), scratch));
    const symlinkPath = path.join(commandDirectory, 'set_output_symlink');
    fs.symlinkSync(outputPath, symlinkPath);
    assert.throws(() => writePairVerifiedOutput(symlinkPath, scratch));
    fs.unlinkSync(symlinkPath);
  } finally {
    fs.unlinkSync(outputPath);
    fs.rmdirSync(commandDirectory);
    fs.rmdirSync(scratch);
  }
});

test('seccomp control uses valid bounded fixture text and reaches sandbox before blocked openat', () => {
  assert.equal(SECCOMP_CONTROL_INPUT, '/dev/block/synthetic /synthetic ext4 ro wait\n');
  assert.ok(Buffer.byteLength(SECCOMP_CONTROL_INPUT) > 0 && Buffer.byteLength(SECCOMP_CONTROL_INPUT) <= 65536);
  assert.equal(SECCOMP_CONTROL_INPUT.trim().split(/\s+/).length, 5);

  const script = fs.readFileSync(path.join(root, 'scripts/first-stage-fstab-native-audit.mjs'), 'utf8');
  assert.match(script, /host\(executable, \['--blocked-open-control'\], work, SECCOMP_CONTROL_INPUT\)/);
  assert.match(script, /passed: !openControl\.error && openControl\.status === null && openControl\.signal === 'SIGSYS' && openControl\.stdout === ''/);

  const harness = fs.readFileSync(path.join(root, 'compat/first-stage-fstab-native-audit/harness.cpp'), 'utf8');
  const inputRead = harness.indexOf('while (std::cin.get(byte))');
  const nonemptyCheck = harness.indexOf('if (input.empty())', inputRead);
  const sandboxInstall = harness.indexOf('        sandbox();', nonemptyCheck);
  const controlBranch = harness.indexOf('if (argc == 2)', sandboxInstall);
  const openat = harness.indexOf('::syscall(SYS_openat', controlBranch);
  assert.ok(inputRead >= 0 && nonemptyCheck > inputRead && sandboxInstall > nonemptyCheck && controlBranch > sandboxInstall && openat > controlBranch);
});

test('source pin set fixes AOSP revision, complete source hashes and parser ranges', () => {
  const pins = JSON.parse(fs.readFileSync(path.join(root, 'compat/first-stage-fstab-native-audit/pins.json')));
  validatePins(pins);
  const changed = structuredClone(pins); changed.files.find(row => row.id === 'fstab-parser').ranges[0].sha256 = '0'.repeat(64);
  assert.throws(() => validatePins(changed));
  for (const id of ['file-header', 'macros-header', 'off64-header', 'unique-fd-header']) {
    for (const [field, value] of [['bytes', 0], ['sha256', '0'.repeat(64)], ['gitBlob', '0'.repeat(40)]]) {
      const modified = structuredClone(pins); modified.files.find(row => row.id === id)[field] = value;
      assert.throws(() => validatePins(modified), `${id} ${field}`);
    }
    const missing = structuredClone(pins); missing.files = missing.files.filter(row => row.id !== id);
    assert.throws(() => validatePins(missing), `${id} must remain pinned`);
  }
});

test('Gitiles commit, complete tree ancestry and source blob binding reject changed or duplicate entries', () => {
  const sourceBytes = Buffer.from('pinned synthetic tree leaf\n'), leaf = [{ name: 'parser.cpp', type: 'blob', mode: 33188, id: gitBlobId(sourceBytes) }];
  const baseId = gitTreeId(leaf), rootEntries = [{ name: 'base', type: 'tree', mode: 16384, id: baseId }], rootId = gitTreeId(rootEntries);
  const source = { commit: 'c', rootTree: rootId, trees: [{ path: '', id: rootId }, { path: 'base', id: baseId }] };
  const trees = { '': { id: rootId, entries: rootEntries }, base: { id: baseId, entries: leaf } };
  const files = [{ path: 'base/parser.cpp', gitBlob: gitBlobId(sourceBytes) }];
  assert.equal(verifyTree(source, files, { commit: 'c', tree: rootId }, trees), undefined);
  assert.throws(() => gitTreeId([...leaf, leaf[0]]), /Duplicate/);
  const broken = structuredClone(trees); broken.base.entries[0].id = 'a'.repeat(40);
  assert.throws(() => verifyTree(source, files, { commit: 'c', tree: rootId }, broken));
  assert.throws(() => verifyTree(source, files, { commit: 'other', tree: rootId }, trees));
});

test('fixed ROM pair and all existing readiness/write gates must remain closed', () => {
  const roms = JSON.parse(fs.readFileSync(path.join(root, 'roms.json')));
  const plan = JSON.parse(fs.readFileSync(path.join(root, 'port-plan.json')));
  validateProject(roms, plan);
  assert.throws(() => validateProject(roms, { ...plan, readyToFlash: true }));
  assert.throws(() => validateProject(roms, { ...plan, deviceWriteAuthorization: { partitionWritesAuthorized: true } }));
  assert.throws(() => validateProject([...roms, roms[0]], plan));
});

test('audit report preserves all false readiness gates and the historical neverallow result without bypass', () => {
  assert.ok(Object.values(CLOSED_GATES).every(value => value === false));
  assert.deepEqual(HISTORICAL_NEVERALLOW_BASELINE, { checks: 5350, failures: 16, conflictingAllows: 8, bypassUsed: false });
});

const diagnosticReport = errors => ({ status: 'blocked-native-parser-audit-incomplete', nativeParserCompleted: false,
  nativeHarnessBuilt: false, nativeHarnessExecuted: false, parserExecuted: false, controls: [], errors, ...CLOSED_GATES });

test('failure diagnostic preserves ordinary verified error and stage facts without changing gates', () => {
  const report = { ...diagnosticReport(['synthetic stage failure']), nativeHarnessBuilt: true };
  const before = structuredClone(report), line = formatFailureDiagnostic(report, true), observed = JSON.parse(line);
  assert.equal(observed.event, 'first-stage-fstab-native-audit-failure');
  assert.equal(observed.failureOnly, true); assert.equal(observed.auditSucceeded, false);
  assert.equal(observed.finalPairReadbackVerified, true); assert.equal(observed.readinessEstablished, false);
  assert.deepEqual(observed.stageFacts, { nativeHarnessBuilt: true, nativeHarnessExecuted: false, parserExecuted: false, controlsRecorded: 0 });
  assert.deepEqual(observed.errors, report.errors); assert.equal(observed.errorsOmitted, 0); assert.equal(observed.errorTextTruncated, false);
  assert.equal(FAILURE_DIAGNOSTIC_MAX_BYTES, 4096);
  assert.ok(Buffer.byteLength(line, 'utf8') <= FAILURE_DIAGNOSTIC_MAX_BYTES);
  assert.deepEqual(report, before);
});

test('native compiler failure summary keeps bounded error lines and strips runner paths and terminal controls', () => {
  const summary = summarizeNativeBuildFailure({ status: 1, signal: null, error: null, stdout: '',
    stderr: '\u001b[31m/home/runner/work/project/work/harness.cpp:17:9: error: no matching function\u001b[0m\n' });
  assert.deepEqual(summary, { exitCode: 1, signal: null, spawnErrorCode: null,
    lines: ['harness.cpp:17:9: error: no matching function'], truncated: false });
  assert.equal(summarizeNativeBuildFailure({ status: 0, signal: null, error: null, stderr: '' }), undefined);
  const large = summarizeNativeBuildFailure({ status: 1, signal: null, stderr: Array.from({ length: 20 }, (_, i) => `${i}: error: ${'x'.repeat(200)}`).join('\n') });
  assert.ok(large.lines.length <= 4);
  assert.ok(Buffer.byteLength(JSON.stringify(large.lines), 'utf8') <= 900);
  assert.equal(large.truncated, true);
});

test('verified failure diagnostic includes compiler facts without opening ROM gates or exceeding its output budget', () => {
  const compiler = summarizeNativeBuildFailure({ status: 1, signal: null, error: null,
    stderr: 'harness.cpp:17:9: error: pinned parser build failed' });
  const report = { ...diagnosticReport(['pinned parser compile/link failed (1)']), nativeBuildFailureDiagnostic: compiler };
  const observed = JSON.parse(formatFailureDiagnostic(report, true));
  assert.deepEqual(observed.nativeBuildFailureDiagnostic, compiler);
  assert.equal(observed.stageFacts.nativeHarnessBuilt, false);
  assert.equal(observed.auditSucceeded, false);
  assert.equal(observed.readinessEstablished, false);
  assert.ok(Buffer.byteLength(JSON.stringify(observed), 'utf8') + 1 <= FAILURE_DIAGNOSTIC_MAX_BYTES);
  assert.equal(formatFailureDiagnostic({ ...report, nativeBuildFailureDiagnostic: { ...compiler, exitCode: '1' } }, true), formatFailureDiagnostic());
});

test('compiler failure facts retain signals and spawn codes and fit alongside maximum escaped report errors', () => {
  const signalled = summarizeNativeBuildFailure({ status: null, signal: 'SIGTERM', stderr: '' });
  assert.deepEqual(signalled, { exitCode: null, signal: 'SIGTERM', spawnErrorCode: null, lines: [], truncated: false });
  const absent = summarizeNativeBuildFailure({ status: null, signal: null, error: { code: 'ENOENT' }, stderr: '' });
  assert.equal(absent.spawnErrorCode, 'ENOENT');
  const compiler = summarizeNativeBuildFailure({ status: 1, signal: null,
    stderr: `harness.cpp:17:9: error: ${'\0\u202e漢💥'.repeat(1000)}\nsecond: error: next` });
  const errors = Array.from({ length: 32 }, () => '\0\u202e漢💥'.repeat(1000));
  const line = formatFailureDiagnostic({ ...diagnosticReport(errors), nativeBuildFailureDiagnostic: compiler }, true);
  const observed = JSON.parse(line);
  assert.ok(Buffer.byteLength(line, 'utf8') <= FAILURE_DIAGNOSTIC_MAX_BYTES);
  assert.equal(observed.finalPairReadbackVerified, true);
  assert.deepEqual(observed.nativeBuildFailureDiagnostic, compiler);
  assert.equal(observed.errorsOmitted, 28);
  assert.equal(observed.errorTextTruncated, true);
  assert.doesNotMatch(line.slice(0, -1), /[\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]/);
});

test('failure diagnostic bounds multibyte error text by serialized UTF8 bytes and preserves code points', () => {
  const short = 'synthetic \u6f22\u5b57 \ud83d\udca5';
  assert.deepEqual(JSON.parse(formatFailureDiagnostic(diagnosticReport([short]), true)).errors, [short]);
  const error = '\u6f22\ud83d\udca5'.repeat(1000), line = formatFailureDiagnostic(diagnosticReport([error]), true), observed = JSON.parse(line);
  assert.ok(Buffer.byteLength(line, 'utf8') <= FAILURE_DIAGNOSTIC_MAX_BYTES);
  assert.ok(Buffer.byteLength(JSON.stringify(observed.errors[0]), 'utf8') <= 768);
  assert.ok(error.startsWith(observed.errors[0])); assert.ok(observed.errors[0].length > 0);
  assert.doesNotMatch(observed.errors[0], /\ufffd|[\ud800-\udbff]$/);
  assert.equal(observed.errorTextTruncated, true);
});

test('failure diagnostic JSON escapes terminal controls, line breaks and workflow-command text', () => {
  const error = 'synthetic "\\\n\r\t\0\x1b\x7f\x85\u061c\u200e\u2028\u2029\u202e\u2066\u2069\n::error::injected';
  const line = formatFailureDiagnostic(diagnosticReport([error]), true);
  assert.deepEqual(JSON.parse(line).errors, [error]);
  assert.equal(line.split('\n').length, 2); assert.ok(line.startsWith('{')); assert.ok(line.endsWith('\n'));
  assert.doesNotMatch(line.slice(0, -1), /[\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]/);
  assert.ok(line.includes('\\u001b')); assert.ok(line.includes('\\u0085'));
  assert.ok(Buffer.byteLength(line, 'utf8') <= FAILURE_DIAGNOSTIC_MAX_BYTES);
});

test('failure diagnostic caps oversized escaped errors and error count within the entire serialized byte budget', () => {
  const errors = Array.from({ length: 32 }, (_, index) => `${index}:` + '\0\ud83d\udca5"\\'.repeat(10000));
  const line = formatFailureDiagnostic(diagnosticReport(errors), true), observed = JSON.parse(line);
  assert.ok(Buffer.byteLength(line, 'utf8') <= FAILURE_DIAGNOSTIC_MAX_BYTES);
  assert.equal(observed.failureOnly, true); assert.equal(observed.auditSucceeded, false);
  assert.equal(observed.finalPairReadbackVerified, true);
  assert.equal(observed.errors.length, 4); assert.equal(observed.errorsOmitted, 28); assert.equal(observed.errorTextTruncated, true);
  for (const [index, error] of observed.errors.entries()) {
    assert.ok(errors[index].startsWith(error));
    assert.ok(Buffer.byteLength(JSON.stringify(error), 'utf8') <= 768);
  }
});

test('failure diagnostic emits no success record and never infers completed stages from a failure', () => {
  const completed = { ...diagnosticReport([]), status: 'completed-native-pinned-aosp-parser-behavior-only', nativeParserCompleted: true };
  assert.equal(formatFailureDiagnostic(completed, true), '');
  const observed = JSON.parse(formatFailureDiagnostic(diagnosticReport([]), true));
  assert.equal(observed.auditSucceeded, false); assert.equal(observed.readinessEstablished, false);
  assert.deepEqual(observed.stageFacts, { nativeHarnessBuilt: false, nativeHarnessExecuted: false, parserExecuted: false, controlsRecorded: 0 });
  assert.deepEqual(observed.errors, []);
});

test('failure diagnostic withholds missing, unverified or invalid pair data using one fixed notice', () => {
  const fixed = formatFailureDiagnostic(), secret = '/uncertain/path\n::error::unverified';
  const doNotInspect = new Proxy({}, { get() { throw new Error('Unverified pair must not be inspected'); } });
  for (const report of [undefined, doNotInspect, diagnosticReport([secret])]) {
    assert.equal(formatFailureDiagnostic(report, false), fixed);
    assert.equal(formatFailureDiagnostic(report, 'true'), fixed);
  }
  for (const report of [undefined, {}, diagnosticReport([{}]), { ...diagnosticReport([secret]), nativeHarnessBuilt: 1 },
    { ...diagnosticReport([secret]), readyToPackage: true },
    { ...diagnosticReport([secret]), nativeBuildFailureDiagnostic: { exitCode: 1, signal: null, spawnErrorCode: null, lines: ['x'.repeat(901)], truncated: true } }]) {
    assert.equal(formatFailureDiagnostic(report, true), fixed);
  }
  const observed = JSON.parse(fixed);
  assert.equal(observed.failureOnly, true); assert.equal(observed.auditSucceeded, false); assert.equal(observed.finalPairReadbackVerified, false);
  assert.equal('stageFacts' in observed, false); assert.equal('errors' in observed, false);
  assert.ok(Buffer.byteLength(fixed, 'utf8') <= FAILURE_DIAGNOSTIC_MAX_BYTES); assert.ok(!fixed.includes(secret));
});

test('project readiness remains closed and the lane owns only its new-prefix files', () => {
  const plan = JSON.parse(fs.readFileSync(path.join(root, 'port-plan.json')));
  assert.equal(plan.readyToPackage, false); assert.equal(plan.readyToFlash, false); assert.equal(plan.deviceBootTested, false);
  for (const filename of ['scripts/first-stage-fstab-native-audit.mjs', 'tests/first-stage-fstab-native-audit.test.mjs', '.github/workflows/first-stage-fstab-native-audit.yml', 'docs/first-stage-fstab-native-audit.md']) assert.match(filename, /first-stage-fstab-native-audit/);
});

test('workflow publishes reports only after the successful pair marker and withholds uncertain pairs', () => {
  const workflow = fs.readFileSync(path.join(root, '.github/workflows/first-stage-fstab-native-audit.yml'), 'utf8');
  const successGate = "steps.audit.outcome == 'success' && steps.audit.outputs.pair_verified == 'true'";
  assert.ok(workflow.split(successGate).length - 1 >= 3);
  assert.match(workflow, /first-stage-fstab-native-audit-reports\/first-stage-fstab-native-audit\.json\s+first-stage-fstab-native-audit-reports\/summary\.md/);
  assert.doesNotMatch(workflow, /path: first-stage-fstab-native-audit-reports\/\*/);
  assert.match(workflow, /steps\.audit\.outcome != 'success' \|\| steps\.audit\.outputs\.pair_verified != 'true'/);
  assert.match(workflow, /path: first-stage-fstab-native-audit-error\.txt/);
  assert.match(workflow, /Report and evidence artifacts were withheld\./);

  const script = fs.readFileSync(path.join(root, 'scripts/first-stage-fstab-native-audit.mjs'), 'utf8');
  assert.ok(script.indexOf('report.nativeBuildFailureDiagnostic = summarizeNativeBuildFailure(build);') < script.indexOf("requireExit(build, 'pinned parser compile/link');"));
  assert.ok(script.indexOf('output.verify(summaryPath); output.verify(reportPath);') < script.indexOf('writePairVerifiedOutput();'));
  assert.ok(script.indexOf('writePairVerifiedOutput();') < script.indexOf("verifiedReport = JSON.parse(json.toString('utf8'));"));
  assert.match(script, /if \(!report\.nativeParserCompleted \|\| report\.errors\.length\) \{\s*process\.exitCode = 1;\s*process\.stderr\.write\(formatFailureDiagnostic\(verifiedReport, verifiedReport !== undefined\)\);/);
  assert.match(script, /main\(\)\.catch\(\(\) => \{ process\.exitCode = 1; process\.stderr\.write\(formatFailureDiagnostic\(\)\); \}\);/);
  assert.match(script, /parserPath: \{ function: 'ReadFstabFile', procMounts: false, variantsExercised: 1 \}/);
  const harness = fs.readFileSync(path.join(root, 'compat/first-stage-fstab-native-audit/harness.cpp'), 'utf8');
  assert.match(harness, /ReadFstabFile\(stream, false, output\)/);
  assert.equal((harness.match(/ReadFstabFile\(/g) ?? []).length, 1);
  const docs = fs.readFileSync(path.join(root, 'docs/first-stage-fstab-native-audit.md'), 'utf8');
  assert.match(docs, /one parser\s+path \(`proc_mounts=false`\)/);
  assert.match(docs, /not equality\s+of every member of the complete `FstabEntry` structure/);
  assert.match(docs, /Historical run 48129382363 was a separate source-function replay with mocked\s+filesystem\/property\/directory I\/O/);
});

test('freeze manifest binds every new lane implementation file and excludes shared owner files', () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(root, 'compat/first-stage-fstab-native-audit/freeze-manifest.json')));
  const expected = ['compat/first-stage-fstab-native-audit/backend.h', 'compat/first-stage-fstab-native-audit/harness.cpp',
    'compat/first-stage-fstab-native-audit/pins.json', 'docs/first-stage-fstab-native-audit.md',
    '.github/workflows/first-stage-fstab-native-audit.yml', 'scripts/first-stage-fstab-native-audit.mjs', 'tests/first-stage-fstab-native-audit.test.mjs'].sort();
  assert.equal(manifest.schema, 1);
  assert.deepEqual(manifest.files.map(row => row.path).sort(), expected);
  for (const row of manifest.files) assert.equal(digest(fs.readFileSync(path.join(root, row.path))), row.sha256, row.path);
});
