import test from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { authenticate, blobId, CLOSED_GATES, digest, fetchPinnedSource, makeProjection, projectRange, SOURCE_FETCH_BUDGET }
  from '../scripts/apex-namespace-source-probe-source.mjs';
import { CASES, caseArgs, expectedResult, validateResult } from '../scripts/apex-namespace-source-probe-cases.mjs';
import { parseDepfile, PROJECT_FILES, readOrdinary, requireHosted, run, validatePins, validateProject,
  validateSymbols, verifyReportPair } from '../scripts/apex-namespace-source-probe.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const owned = path.join(root, 'compat/apex-namespace-source-probe');
const pins = JSON.parse(fs.readFileSync(path.join(owned, 'pins.json'), 'utf8'));
const clone = value => structuredClone(value);
const env = { GITHUB_ACTIONS: 'true', GITHUB_REPOSITORY: 'lyanteo/vayu-miui-a10', RUNNER_ENVIRONMENT: 'github-hosted',
  RUNNER_OS: 'Linux', RUNNER_ARCH: 'X64', GITHUB_WORKSPACE: '/home/runner/work/vayu-miui-a10/vayu-miui-a10',
  RUNNER_TEMP: '/home/runner/work/_temp', GITHUB_RUN_ID: '123', GITHUB_RUN_ATTEMPT: '1', GITHUB_SHA: 'a'.repeat(40) };
const pinFor = (bytes, extra = {}) => ({ bytes: bytes.length, sha256: digest(bytes), gitBlob: blobId(bytes), ...extra });
function sourceClock() {
  let milliseconds = 0; const waits = [];
  return { now: () => milliseconds, waits, advance: value => { milliseconds += value; },
    wait: async value => { waits.push(value); milliseconds += value; } };
}
function failedHttp(status, discarded) {
  return { status, body: { cancel: async () => { discarded.push(status); },
    values: () => assert.fail('HTTP error bodies must not be read') } };
}
const temporary = fn => {
  const directory = fs.mkdtempSync(path.join(root, '.apex-source-js-'));
  try { return fn(directory); } finally { fs.rmSync(directory, { recursive: true }); }
};

function syntheticProjection() {
  const sources = {}, files = [];
  for (const file of pins.files) {
    const ranges = [], chunks = []; let line = 1;
    for (const range of file.ranges) {
      const bytes = Buffer.from(`// synthetic range: ${range.id}\n  body_${line} {\n    // preserve whitespace\n  }\n`);
      chunks.push(bytes); ranges.push({ id: range.id, firstLine: line, lastLine: line + 3, ...pinFor(bytes) });
      line += 4;
    }
    const bytes = Buffer.concat(chunks); sources[file.id] = bytes;
    files.push({ id: file.id, member: file.member, ...pinFor(bytes), ranges });
  }
  return { sources, pins: { files } };
}

test('project preflight uses only nine independent new-prefix files and preserves false readiness', () => {
  validateProject(); validatePins(pins);
  assert.equal(PROJECT_FILES.length, 9);
  assert.equal(new Set(PROJECT_FILES).size, 9);
  assert.ok(PROJECT_FILES.every(file => file.includes('apex-namespace-source-probe')));
  assert.ok(Object.values(CLOSED_GATES).every(value => value === false));
  for (const relative of PROJECT_FILES.filter(file => file.endsWith('.mjs') && file.startsWith('scripts/'))) {
    const source = fs.readFileSync(path.join(root, relative), 'utf8');
    const imports = [...source.matchAll(/from ['"]([^'"]+)['"]/g)].map(match => match[1]);
    assert.ok(imports.every(specifier => specifier.startsWith('node:') || specifier.startsWith('./apex-namespace-source-probe')));
  }
});

test('Q commit, raw pins, member identity and every range tuple are fixed before projection', () => {
  for (const mutate of [p => p.revision = '0'.repeat(40), p => p.repository += '/other', p => p.files.reverse(),
    p => p.files.pop(), p => p.files[0].bytes++, p => p.files[1].sha256 = '0'.repeat(64),
    p => p.files[0].member = 'init/other.cpp', p => p.files[0].gitBlob = '0'.repeat(40),
    p => p.files[0].ranges.reverse(), p => p.files[0].ranges[0].firstLine++,
    p => p.files[0].ranges[2].lastLine++, p => p.files[1].ranges[0].sha256 = '0'.repeat(64),
    p => p.files[0].ranges[6].bytes--]) {
    const changed = clone(pins); mutate(changed); assert.throws(() => validatePins(changed), /differ/);
  }
});

test('authentication rejects changed raw content, length, blob and whitespace', () => {
  const bytes = Buffer.from('source line\n  unchanged\r\n');
  authenticate(bytes, pinFor(bytes));
  for (const changed of [Buffer.from('source Line\n  unchanged\r\n'), Buffer.concat([bytes, Buffer.from('\n')]),
    Buffer.from(bytes.toString().replace('\r\n', '\n'))]) assert.throws(() => authenticate(changed, pinFor(bytes)), /differ/);
  assert.throws(() => authenticate(bytes, { ...pinFor(bytes), gitBlob: '0'.repeat(40) }), /differ/);
});

test('range extraction is inclusive and byte exact with CRLF and a final incomplete line', () => {
  const bytes = Buffer.from('one\r\n  two\r\nthree');
  const part = Buffer.from('  two\r\nthree');
  assert.deepEqual(projectRange(bytes, { firstLine: 2, lastLine: 3, ...pinFor(part) }), part);
  for (const [firstLine, lastLine] of [[0, 1], [2, 1], [1, 4], [1.5, 2]]) {
    assert.throws(() => projectRange(bytes, { firstLine, lastLine, ...pinFor(part) }), /range/);
  }
  assert.throws(() => projectRange(bytes, { firstLine: 1, lastLine: 3, ...pinFor(part) }), /differ/);
  assert.throws(() => projectRange(Buffer.from([255]), { firstLine: 1, lastLine: 1, ...pinFor(Buffer.from([255])) }), /range/);
});

test('synthetic projection preserves every selected range verbatim without token substitutions', () => {
  const fixture = syntheticProjection(), projection = makeProjection(fixture.sources, fixture.pins);
  assert.equal(projection.observations.length, 8);
  assert.equal(projection.sha256, digest(projection.text));
  for (const file of fixture.pins.files) {
    for (const range of file.ranges) {
      const body = projectRange(fixture.sources[file.id], range).toString();
      assert.ok(projection.text.includes(body));
      assert.equal(projection.text.split(body).length, 2);
    }
  }
  assert.match(projection.text, /using apex_probe::mount/);
  assert.match(projection.text, /void ProbeSecondStageOrdering\(\)/);
  assert.doesNotMatch(projection.text, /#define (mount|unshare|setns|open)/);
  assert.ok(projection.observations.every(row => row.bytesUnchanged));
});

test('whole-file authentication precedes range parsing and a changed range or duplicate is rejected', () => {
  const fixture = syntheticProjection();
  fixture.pins.files[0].ranges[0].firstLine = 0;
  fixture.sources.namespace[0] ^= 1;
  assert.throws(() => makeProjection(fixture.sources, fixture.pins), /source bytes/);
  const rangeMismatch = syntheticProjection(); rangeMismatch.pins.files[0].ranges[0].sha256 = '0'.repeat(64);
  assert.throws(() => makeProjection(rangeMismatch.sources, rangeMismatch.pins), /differ/);
  const duplicate = syntheticProjection(); duplicate.pins.files[0].ranges[1].id = 'MakeShared';
  assert.throws(() => makeProjection(duplicate.sources, duplicate.pins), /Duplicate/);
  const missing = syntheticProjection(); missing.pins.files[1].ranges = [];
  assert.throws(() => makeProjection(missing.sources, missing.pins), /Missing/);
});

test('small source transport uses the exact revision/member URL and authenticates decoded raw bytes', async () => {
  const bytes = Buffer.from('synthetic raw source\n'); const pin = { ...pins.files[0], ...pinFor(bytes) };
  let calls = 0;
  const raw = await fetchPinnedSource(pin, pins, async (url, options) => {
    calls++; assert.equal(url, `${pins.repository}/+/${pins.revision}/init/mount_namespace.cpp?format=TEXT`);
    assert.equal(options.redirect, 'error'); assert.ok(options.signal instanceof AbortSignal);
    return new Response(bytes.toString('base64'));
  });
  assert.deepEqual(raw, bytes); assert.equal(calls, 1);
});

test('source transport rejects wrong endpoints and budgets before fetching', async () => {
  const noFetch = async () => assert.fail('must not fetch');
  for (const changed of [{ ...pins, repository: 'https://other.invalid' }, { ...pins, revision: 'a'.repeat(40) }]) {
    await assert.rejects(fetchPinnedSource(pins.files[0], changed, noFetch), /endpoint/);
  }
  for (const pin of [{ ...pins.files[0], member: '../init.cpp' }, { ...pins.files[0], bytes: 65537 },
    { ...pins.files[0], bytes: 0 }, { ...pins.files[0], bytes: 0.1 },
    { ...pins.files[0], sha256: undefined }, { ...pins.files[0], gitBlob: undefined },
    { ...pins.files[0], sha256: 'x'.repeat(64) }, { ...pins.files[0], gitBlob: 'x'.repeat(40) }]) {
    await assert.rejects(fetchPinnedSource(pin, pins, noFetch), /budget/);
  }
});

test('transient HTTP statuses retry only the fixed source and preserve complete authentication', async () => {
  const bytes = Buffer.from('synthetic raw source\n'), pin = { ...pins.files[0], ...pinFor(bytes) };
  const statuses = [408, 429, 500, 502, 503, 504];
  assert.deepEqual(SOURCE_FETCH_BUDGET.retryStatuses, statuses);
  for (const status of statuses) {
    const clock = sourceClock(), discarded = [], signals = []; let calls = 0;
    const raw = await fetchPinnedSource(pin, pins, async (url, options) => {
      assert.equal(url, `${pins.repository}/+/${pins.revision}/${pin.member}?format=TEXT`);
      assert.equal(options.redirect, 'error'); assert.ok(options.signal instanceof AbortSignal);
      assert.equal(options.signal.aborted, false); signals.push(options.signal);
      return ++calls === 1 ? failedHttp(status, discarded) : new Response(bytes.toString('base64'));
    }, clock);
    assert.deepEqual(raw, bytes); assert.equal(calls, 2);
    assert.deepEqual(clock.waits, [1000]); assert.deepEqual(discarded, [status]);
    assert.notEqual(signals[0], signals[1]);
  }
});

test('two transient responses may recover on attempt three with bounded waits and no header override', async () => {
  const bytes = Buffer.from('small source\n'), pin = { ...pins.files[0], ...pinFor(bytes) };
  const clock = sourceClock(), discarded = []; let calls = 0;
  const raw = await fetchPinnedSource(pin, pins, async () => {
    calls++;
    if (calls === 3) return new Response(bytes.toString('base64'));
    return { ...failedHttp(calls === 1 ? 503 : 429, discarded),
      headers: { get: () => assert.fail('response headers cannot expand a fixed retry budget') } };
  }, clock);
  assert.deepEqual(raw, bytes); assert.equal(calls, 3);
  assert.deepEqual(clock.waits, [1000, 2000]); assert.deepEqual(discarded, [503, 429]);
});

test('repeated transient statuses exhaust exactly three requests, discarding all error bodies', async () => {
  const bytes = Buffer.from('small\n'), pin = { ...pins.files[0], ...pinFor(bytes) };
  for (const status of [408, 429, 500, 502, 503, 504]) {
    const clock = sourceClock(), discarded = []; let calls = 0;
    await assert.rejects(fetchPinnedSource(pin, pins, async () => {
      assert.ok(++calls <= 3); return failedHttp(status, discarded);
    }, clock), new RegExp(`Source HTTP failure: ${status} \\(attempt 3/3\\)`));
    assert.equal(calls, 3); assert.deepEqual(clock.waits, [1000, 2000]);
    assert.deepEqual(discarded, [status, status, status]);
  }
});

test('nontransient HTTP statuses, missing 200 bodies and transport errors fail without retry', async () => {
  const bytes = Buffer.from('small\n'), pin = { ...pins.files[0], ...pinFor(bytes) };
  for (const status of [204, 301, 302, 307, 308, 400, 401, 403, 404, 409, 418, 501, 505]) {
    const clock = sourceClock(), discarded = []; let calls = 0;
    await assert.rejects(fetchPinnedSource(pin, pins, async () => {
      calls++; return failedHttp(status, discarded);
    }, clock), new RegExp(`Source HTTP failure: ${status}`));
    assert.equal(calls, 1); assert.deepEqual(clock.waits, []); assert.deepEqual(discarded, [status]);
  }
  const clock = sourceClock(); let calls = 0;
  await assert.rejects(fetchPinnedSource(pin, pins, async () => {
    calls++; return { status: 200, body: null };
  }, clock), /Source HTTP failure: 200/);
  assert.equal(calls, 1); assert.deepEqual(clock.waits, []);
  for (const error of [new TypeError('synthetic transport failure'), new DOMException('synthetic timeout', 'TimeoutError')]) {
    const timer = sourceClock(); let attempts = 0;
    await assert.rejects(fetchPinnedSource(pin, pins, async () => { attempts++; throw error; }, timer),
      caught => caught === error);
    assert.equal(attempts, 1); assert.deepEqual(timer.waits, []);
  }
});

test('transport and partial-stream failures after an HTTP retry never trigger another request', async () => {
  const bytes = Buffer.from('synthetic\n'), pin = { ...pins.files[0], ...pinFor(bytes) };
  for (const stream of [false, true]) {
    const clock = sourceClock(), discarded = [], error = new TypeError('synthetic transport cut');
    let calls = 0, cancelled = 0;
    await assert.rejects(fetchPinnedSource(pin, pins, async () => {
      if (++calls === 1) return failedHttp(503, discarded);
      if (!stream) throw error;
      return { status: 200, body: { values: async function* () { yield Buffer.from('c3lu'); throw error; },
        cancel: async () => { cancelled++; } } };
    }, clock), caught => caught === error);
    assert.equal(calls, 2); assert.deepEqual(clock.waits, [1000]);
    assert.equal(cancelled, +stream); assert.deepEqual(discarded, [503]);
  }
});

test('source time budget covers requests and waits and shrinks the third timeout', async t => {
  const bytes = Buffer.from('synthetic\n'), pin = { ...pins.files[0], ...pinFor(bytes) };
  assert.equal(SOURCE_FETCH_BUDGET.attempts, 3); assert.equal(SOURCE_FETCH_BUDGET.totalMilliseconds, 45000);
  assert.equal(SOURCE_FETCH_BUDGET.requestMilliseconds, 20000);
  assert.deepEqual(SOURCE_FETCH_BUDGET.retryMilliseconds, [1000, 2000]);
  const timeouts = [];
  t.mock.method(AbortSignal, 'timeout', milliseconds => { timeouts.push(milliseconds); return new AbortController().signal; });
  const clock = sourceClock(), discarded = []; let calls = 0;
  const raw = await fetchPinnedSource(pin, pins, async () => {
    if (++calls === 3) { clock.advance(5999); return new Response(bytes.toString('base64')); }
    clock.advance(18000); return failedHttp(503, discarded);
  }, clock);
  assert.deepEqual(raw, bytes); assert.equal(calls, 3);
  assert.deepEqual(timeouts, [20000, 20000, 6000]); assert.equal(clock.now(), 44999);
  assert.deepEqual(clock.waits, [1000, 2000]); assert.deepEqual(discarded, [503, 503]);
});

test('exhausted total budget forbids waits, requests, or source acceptance at the deadline', async t => {
  const bytes = Buffer.from('synthetic\n'), pin = { ...pins.files[0], ...pinFor(bytes) };
  t.mock.method(AbortSignal, 'timeout', () => new AbortController().signal);
  for (const mode of ['request', 'wait', 'insufficient-wait', 'deadline-body']) {
    const clock = sourceClock(), discarded = []; let calls = 0;
    if (mode === 'wait') clock.wait = async pause => { clock.waits.push(pause); clock.advance(45000); };
    if (mode === 'insufficient-wait') clock.wait = async pause => { clock.waits.push(pause); clock.advance(43000); };
    await assert.rejects(fetchPinnedSource(pin, pins, async () => {
      calls++;
      if (mode === 'request') { clock.advance(45000); return failedHttp(503, discarded); }
      if (mode === 'deadline-body' && calls === 3) {
        return { status: 200, body: { values: async function* () {
          yield Buffer.from(bytes.toString('base64')); clock.advance(6000);
        }, cancel: async () => { discarded.push(200); } } };
      }
      if (mode === 'deadline-body') clock.advance(18000);
      return failedHttp(503, discarded);
    }, clock), /total time budget/);
    assert.equal(calls, mode === 'insufficient-wait' ? 2 : mode === 'deadline-body' ? 3 : 1);
    assert.deepEqual(clock.waits, mode === 'request' ? [] : mode === 'deadline-body' ? [1000, 2000] : [1000]);
    assert.equal(discarded.length, calls);
  }
});

test('request timeout rejects slow headers, bodies, and an aborted signal without retry', async t => {
  const bytes = Buffer.from('synthetic\n'), pin = { ...pins.files[0], ...pinFor(bytes) };
  let controller;
  t.mock.method(AbortSignal, 'timeout', () => { controller = new AbortController(); return controller.signal; });
  for (const mode of ['headers', 'body', 'aborted']) {
    const clock = sourceClock(); let calls = 0, cancelled = false;
    await assert.rejects(fetchPinnedSource(pin, pins, async () => {
      calls++;
      if (mode === 'headers') clock.advance(20000);
      if (mode === 'aborted') controller.abort(new DOMException('synthetic abort', 'TimeoutError'));
      return { status: 200, body: { values: async function* () {
        if (mode === 'body') clock.advance(20000);
        yield Buffer.from(bytes.toString('base64'));
      }, cancel: async () => { cancelled = true; } } };
    }, clock), mode === 'aborted' ? /synthetic abort/ : /request time budget/);
    assert.equal(calls, 1); assert.deepEqual(clock.waits, []); assert.equal(cancelled, true);
  }
});

test('source transport never retries oversized, malformed, noncanonical or unauthenticated 200 bodies', async () => {
  const bytes = Buffer.from('synthetic\n'), pin = { ...pins.files[0], ...pinFor(bytes) };
  for (const [encoded, actualPin] of [
    [bytes.toString('base64') + '\n', pin], ['!'.repeat(16), pin], [bytes.toString('base64').slice(0, -4), pin],
    [Buffer.from('Synthetic\n').toString('base64'), pin],
    [Buffer.from(bytes.toString('base64')).map(c => c | 128), pin],
    ['YR==', { ...pins.files[0], ...pinFor(Buffer.from('a')) }],
    [Buffer.from('x').toString('base64'), { ...pins.files[0], ...pinFor(Buffer.from('xx')) }],
    [bytes.toString('base64'), { ...pin, sha256: '0'.repeat(64) }],
    [bytes.toString('base64'), { ...pin, gitBlob: '0'.repeat(40) }],
  ]) {
    for (const afterRetry of [false, true]) {
      const clock = sourceClock(), discarded = []; let calls = 0;
      await assert.rejects(fetchPinnedSource(actualPin, pins, async () => {
        if (++calls === 1 && afterRetry) return failedHttp(503, discarded);
        return new Response(encoded);
      }, clock));
      assert.equal(calls, afterRetry ? 2 : 1); assert.deepEqual(clock.waits, afterRetry ? [1000] : []);
    }
  }
  let cancelled = false, calls = 0; const clock = sourceClock();
  await assert.rejects(fetchPinnedSource(pin, pins, async () => new Response(new ReadableStream({
    start(controller) { calls++; controller.enqueue(Buffer.alloc(1024)); }, cancel() { cancelled = true; },
  })), clock), /budget/);
  assert.equal(cancelled, true); assert.equal(calls, 1); assert.deepEqual(clock.waits, []);
});

test('chunked 200 body shares one exact byte budget after two discarded failures', async () => {
  const bytes = Buffer.from('synthetic\n'), encoded = Buffer.from(bytes.toString('base64'));
  const pin = { ...pins.files[0], ...pinFor(bytes) };
  for (const oversized of [false, true]) {
    const clock = sourceClock(), discarded = []; let calls = 0, cancelled = false;
    const result = fetchPinnedSource(pin, pins, async () => {
      if (++calls < 3) return failedHttp(503, discarded);
      return new Response(new ReadableStream({ start(controller) {
        controller.enqueue(encoded.subarray(0, 3)); controller.enqueue(encoded.subarray(3));
        if (oversized) controller.enqueue(Buffer.from('x'));
        else controller.close();
      }, cancel() { cancelled = true; } }));
    }, clock);
    if (oversized) await assert.rejects(result, /response budget/);
    else assert.deepEqual(await result, bytes);
    assert.equal(calls, 3); assert.deepEqual(clock.waits, [1000, 2000]);
    assert.deepEqual(discarded, [503, 503]); assert.equal(cancelled, oversized);
  }
});

test('native entry rejects local, Android, ARM, self-hosted and foreign contexts', async t => {
  requireHosted(env, 'linux', 'x64', env.GITHUB_WORKSPACE);
  for (const [platform, arch] of [['android', 'arm64'], ['linux', 'arm64'], ['darwin', 'x64']]) {
    assert.throws(() => requireHosted(env, platform, arch, env.GITHUB_WORKSPACE), /hosted/);
  }
  for (const key of Object.keys(env)) {
    const value = key === 'GITHUB_SHA' ? 'untrusted' : key === 'RUNNER_ENVIRONMENT' ? 'self-hosted' : '';
    assert.throws(() => requireHosted({ ...env, [key]: value }, 'linux', 'x64', env.GITHUB_WORKSPACE), /hosted/);
  }
  assert.throws(() => requireHosted(env, 'linux', 'x64', env.GITHUB_WORKSPACE + '/.'), /hosted/);
  t.mock.method(process, 'cwd', () => '/synthetic-local-context');
  await assert.rejects(run(), /hosted/); // Guard is the first operation, including in hosted JS tests.
});

test('modeled directory-only and absent APEX fail before all namespace/property/RC calls', () => {
  for (const id of ['apex-absent', 'apex-directory-only', 'apex-propagation-failure']) {
    const result = expectedResult(CASES.find(c => c.id === id));
    assert.equal(result.result, false); assert.equal(result.fatal, true);
    assert.deepEqual(result.events, ['mount:/:shared:1:0', 'mount:/apex:private:0:-1',
      'log:ERROR:Failed to change propagation type to private', 'log:FATAL:SetupMountNamespaces failed']);
    assert.deepEqual(result.fds, [-1, -1]); assert.deepEqual(result.ids, ['', '']);
  }
  assert.deepEqual(expectedResult(CASES[0]).events, ['mount:/:shared:1:-1',
    'log:ERROR:Failed to change propagation type to shared', 'log:FATAL:SetupMountNamespaces failed']);
});

test('ordinary and recovery branch contracts preserve short-circuiting and inode-like namespace IDs', () => {
  for (const id of ['independent-non-updatable', 'property-absent', 'updatable-recovery']) {
    const result = expectedResult(CASES.find(c => c.id === id));
    assert.equal(result.result, true); assert.equal(result.fatal, false);
    assert.deepEqual(result.fds, [10, 11]); assert.deepEqual(result.ids, ['mnt:[3101]', 'mnt:[3101]']);
    assert.ok(result.events.includes('LoadBootScripts'));
    assert.ok(!result.events.some(event => /^(unshare|setns):/.test(event)));
    assert.equal(result.events.some(event => event.startsWith('recovery:')), id === 'updatable-recovery');
  }
});

test('updatable branch has separate namespace IDs and restores bootstrap after both handles are saved', () => {
  const result = expectedResult(CASES.find(c => c.id === 'updatable-two-namespaces'));
  assert.deepEqual(result.ids, ['mnt:[3101]', 'mnt:[3102]']);
  assert.equal(result.currentNamespace, 3101);
  const events = result.events;
  assert.ok(events.indexOf('unshare:131072:0') < events.indexOf('fd.reset:1:-1:11'));
  assert.ok(events.indexOf('readlink:/proc/self/ns/mnt:mnt:[3102]') < events.indexOf('setns:10:131072:0'));
  assert.equal(events.at(-1), 'LoadBootScripts');
});

test('unshare and setns failures bind fatal source ordering before script loading', () => {
  const unshare = expectedResult(CASES.find(c => c.id === 'unshare-failure'));
  const setns = expectedResult(CASES.find(c => c.id === 'setns-failure'));
  assert.deepEqual(unshare.fds, [10, -1]); assert.deepEqual(setns.fds, [10, 11]);
  assert.equal(setns.currentNamespace, 3102);
  for (const result of [unshare, setns]) {
    assert.equal(result.fatal, true); assert.equal(result.result, false);
    assert.ok(!result.events.includes('LoadBootScripts')); assert.ok(!result.events.includes('InitializeSubcontexts'));
    assert.equal(result.events.at(-1), 'log:FATAL:SetupMountNamespaces failed');
  }
});

test('open and namespace-ID failure contracts expose the original unchecked helper results', () => {
  for (const c of CASES.filter(c => c.openFail || c.linkFail)) {
    const result = expectedResult(c);
    assert.equal(result.fatal, c.id === 'bootstrap-open-failure-updatable');
    assert.equal(result.events.includes('LoadBootScripts'), !result.fatal);
    if (c.openFail) assert.equal(result.fds[c.openFail - 1], -1);
    if (c.linkFail) assert.equal(result.ids[c.linkFail - 1], '');
  }
});

test('all native cases are bounded, distinct and reject changed event/result metadata', () => {
  assert.equal(CASES.length, 22); assert.equal(new Set(CASES.map(c => c.id)).size, 22);
  for (const c of CASES) {
    assert.equal(caseArgs(c).length, 11);
    assert.ok(caseArgs(c).join(' ').length < 128);
    const result = expectedResult(c); validateResult(result, c);
    for (const mutate of [r => r.events.reverse(), r => r.result = !r.result, r => r.fds[0] = 999,
      r => r.currentNamespace = 999, r => r.ids.push('mnt:[fake]'), r => r.sandbox = false,
      r => r.events.push('unexpected stat inode call')]) {
      const changed = clone(result); mutate(changed);
      if (JSON.stringify(changed) !== JSON.stringify(result)) assert.throws(() => validateResult(changed, c), /contract/);
    }
  }
});

test('direct helpers cover propagation type and recursive flag without namespace calls', () => {
  for (const c of CASES.filter(c => c.mode !== 'setup')) {
    assert.deepEqual(expectedResult(c).events, [`mount:/probe:${c.mode}:${+c.recursive}:0`]);
  }
});

test('depfile parser keeps all transitive system headers and rejects ambiguity or excessive paths', () => {
  const body = '/work/probe.o: /work/harness.cpp \\\n /work/backend.h /usr/include/string.h /work/projection.inc /usr/include/string.h\n';
  assert.deepEqual(parseDepfile(body), ['/usr/include/string.h', '/work/backend.h', '/work/harness.cpp', '/work/projection.inc']);
  for (const bad of ['no target', '/work/other.o: /a', '/work/probe.o: relative.h', '/work/probe.o: /a/../b',
    '/work/probe.o: /a\\ b', '/work/probe.o: /a\nsecond.o: /b', '/work/probe.o: ',
    '/work/probe.o: ' + Array.from({ length: 513 }, (_, i) => `/header${i}`).join(' ')]) {
    assert.throws(() => parseDepfile(bad), /dep|canonical|probe/);
  }
});

test('ELF imports reject native mount, namespace, proc, exec and device backends', () => {
  const row = name => `  11: 0000000000000000 0 FUNC GLOBAL DEFAULT UND ${name}@GLIBC_2.2.5 (2)\n`;
  assert.deepEqual(validateSymbols(row('write') + row('syscall') + row('write')), ['syscall', 'write']);
  for (const name of ['mount', 'unshare', 'setns', 'open', 'open64', 'openat64', 'readlink', 'readlinkat',
    'execve', 'system', 'popen', 'ioctl', 'socket', 'connect']) assert.throws(() => validateSymbols(row(name)), /Forbidden/);
  assert.throws(() => validateSymbols('no symbol table'), /Forbidden/);
});

test('bounded ordinary file reader rejects symlinks, hardlinks, oversized files and symlink ancestors', () => temporary(directory => {
  const filename = path.join(directory, 'input'); fs.writeFileSync(filename, 'ordinary');
  assert.equal(readOrdinary(filename).bytes.toString(), 'ordinary');
  assert.throws(() => readOrdinary(filename, 2), /Bounded/);
  const link = path.join(directory, 'link'); fs.symlinkSync(filename, link);
  assert.throws(() => readOrdinary(link), /ordinary/);
  const hardlink = path.join(directory, 'hardlink'); fs.linkSync(filename, hardlink);
  assert.throws(() => readOrdinary(filename), /single-link/); fs.unlinkSync(hardlink);
  const alias = path.join(directory, 'alias'); fs.symlinkSync(directory, alias);
  assert.throws(() => readOrdinary(path.join(alias, 'input')), /symlink/);
}));

function reportFixture(directory) {
  const report = { schema: 1, lane: 'apex-namespace-source-probe', status: 'blocked-source-probe-incomplete',
    errors: ['synthetic, no native execution'], controls: [], ...CLOSED_GATES };
  const reportBytes = Buffer.from(JSON.stringify(report)); const summary = Buffer.from('Synthetic blocked report.\n');
  const completion = { schema: 1, status: report.status, reviewFiles: PROJECT_FILES,
    reportSha256: digest(reportBytes), summarySha256: digest(summary), ...CLOSED_GATES };
  const save = () => {
    fs.writeFileSync(path.join(directory, 'apex-namespace-source-probe.json'), JSON.stringify(report));
    fs.writeFileSync(path.join(directory, 'summary.md'), summary);
    fs.writeFileSync(path.join(directory, 'completion.json'), JSON.stringify(completion));
  };
  return { report, completion, save };
}

test('report readback accepts a truthful blocked pair and rejects mismatched bytes or open gates', () => temporary(directory => {
  const fixture = reportFixture(directory); fixture.save(); verifyReportPair(directory);
  fs.appendFileSync(path.join(directory, 'summary.md'), 'changed');
  assert.throws(() => verifyReportPair(directory), /differ/);
  fixture.save(); fixture.report.readyToPackage = true;
  fixture.completion.reportSha256 = digest(JSON.stringify(fixture.report)); fixture.save();
  assert.throws(() => verifyReportPair(directory), /gates/);
}));

test('report verifier refuses an unsupported success claim even with correct report hash', () => temporary(directory => {
  const fixture = reportFixture(directory);
  fixture.report.status = fixture.completion.status = 'modeled-source-controls-passed';
  fixture.completion.reportSha256 = digest(JSON.stringify(fixture.report)); fixture.save();
  assert.throws(() => verifyReportPair(directory), /lacks/);
}));

test('successful report readback independently validates every case identity, stage and source pin', () => temporary(directory => {
  const fixture = reportFixture(directory);
  fixture.report.status = fixture.completion.status = 'modeled-source-controls-passed';
  Object.assign(fixture.report, { errors: [], sourceProjectionCompleted: true, nativeHarnessBuilt: true,
    nativeHarnessExecuted: true, sourcePins: pins, inputIntegrity: { unchanged: true },
    controls: [{ id: 'seccomp-blocks-getpid', status: null, signal: 'SIGSYS', passed: true },
      ...CASES.map(c => ({ id: c.id, passed: true, ...expectedResult(c) }))] });
  const original = clone(fixture.report);
  const save = () => { fixture.completion.reportSha256 = digest(JSON.stringify(fixture.report)); fixture.save(); };
  save(); verifyReportPair(directory);
  for (const mutate of [r => r.nativeHarnessBuilt = false, r => r.controls[2].events.reverse(),
    r => r.controls[2].id = 'duplicate', r => r.controls[0].signal = 'SIGKILL',
    r => r.sourcePins.files[0].sha256 = '0'.repeat(64), r => r.controls[1].ids.push('unexpected')]) {
    Object.assign(fixture.report, clone(original)); mutate(fixture.report); save();
    assert.throws(() => verifyReportPair(directory));
  }
}));

test('workflow keeps native execution manual, host-bound, focused and report-verification-gated', () => {
  const workflow = fs.readFileSync(path.join(root, '.github/workflows/apex-namespace-source-probe.yml'), 'utf8');
  assert.match(workflow, /workflow_dispatch:/); assert.match(workflow, /runs-on: ubuntu-24\.04/);
  assert.match(workflow, /persist-credentials: false/);
  assert.match(workflow, /node --test tests\/apex-namespace-source-probe\.test\.mjs/);
  assert.match(workflow, /verify-reports/);
  assert.equal([...workflow.matchAll(/uses: actions\/upload-artifact@v4/g)].length, 2);
  assert.doesNotMatch(workflow, /node --test tests\/\*|workflow_run|pull_request|push:|gh workflow|\.zip|\.img|ROM_URL/);
  const harness = fs.readFileSync(path.join(owned, 'harness.cpp'), 'utf8');
  assert.match(harness, /defined\(__ANDROID__\)/);
  assert.match(harness, /::syscall\(SYS_getpid\)/);
  assert.doesNotMatch(harness, /ALLOW\((mount|open|openat|unshare|setns|execve|ioctl|socket|readlink)\)/);
});
