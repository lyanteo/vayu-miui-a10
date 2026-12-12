import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import fsDefault from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { Readable } from 'node:stream';
import { createServer } from 'node:http';
import { createGunzip, gzipSync } from 'node:zlib';
import { fileURLToPath } from 'node:url';
import { syncBuiltinESMExports } from 'node:module';
import test from 'node:test';
import * as stockAudit from '../scripts/stock-liblp-geometry-audit.mjs';
import { STOCK_SOURCE, STOCK_LIMITS, STOCK_TRANSFER, STOCK_PINS, STOCK_CLOSED_GATES, OTA_COMPONENTS, requireStockRunner,
  validateDownloadHeaders, validateArchiveIdentity, safeTarName, parsePax, scanTar, imageMember, selectCandidates,
  componentBinding, classifyImage, geometryBounds, metadataBounds, verifySerializedChecksums, sparseHeader,
  sparseChunk, validateTopology, validateDecodedReport, auditStockInputs, initialStockReport,
  writeFinalStockOutputs, transferArchiveRanges, downloadStockArchiveFile, persistTransferEvidence } from '../scripts/stock-liblp-geometry-audit.mjs';

const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
// Small invented format fixtures only. They do not claim stock values, native
// API acceptance, archive membership, allocation, or any device result.
function tarHeader(name, size = 0, type = '0', extra = {}) {
  const h = Buffer.alloc(512); h.write(name); h.write('0000600\0', 100); h.write('0000000\0', 108); h.write('0000000\0', 116);
  h.write(`${size.toString(8).padStart(11, '0')}\0`, 124); h.write('00000000000\0', 136);
  h.fill(32, 148, 156); h.write(type, 156); h.write('ustar\0', 257); h.write('00', 263);
  if (extra.link) h.write(extra.link, 157); if (extra.prefix) h.write(extra.prefix, 345);
  let sum = 0; for (const b of h) sum += b;
  h.write(`${sum.toString(8).padStart(6, '0')}\0 `, 148); return h;
}
function tar(members, trailer = Buffer.alloc(1024)) {
  return Buffer.concat([...members.flatMap(({ name, bytes = Buffer.alloc(0), type = '0', size = bytes.length, ...rest }) =>
    [tarHeader(name, size, type, rest), bytes, Buffer.alloc((512 - bytes.length % 512) % 512)]), trailer]);
}
async function scan(bytes, options) {
  // Exercise arbitrary compressed-stream boundaries without giant buffers.
  return scanTar(Readable.from((function* () { for (let i = 0; i < bytes.length; i += 79) yield bytes.subarray(i, i + 79); })()), options);
}
function pax(key, value) {
  const body = `${key}=${value}\n`; let n = Buffer.byteLength(body) + 2;
  while (Buffer.byteLength(`${n} ${body}`) !== n) n = Buffer.byteLength(`${n} ${body}`);
  return Buffer.from(`${n} ${body}`);
}
function geometry(maximum = 65536, slots = 2) {
  const g = Buffer.alloc(4096); g.writeUInt32LE(0x616c4467); g.writeUInt32LE(52, 4);
  g.writeUInt32LE(maximum, 40); g.writeUInt32LE(slots, 44); g.writeUInt32LE(4096, 48);
  Buffer.from(hash(g.subarray(0, 52)), 'hex').copy(g, 8); return g;
}
function metadata() {
  const h = Buffer.alloc(128), tables = Buffer.alloc(52 + 24 + 48 + 64);
  h.writeUInt32LE(0x414c5030); h.writeUInt16LE(10, 4); h.writeUInt32LE(128, 8); h.writeUInt32LE(tables.length, 44);
  let pos = 0;
  for (const [at, stride] of [[80, 52], [92, 24], [104, 48], [116, 64]]) { h.writeUInt32LE(pos, at); h.writeUInt32LE(1, at + 4); h.writeUInt32LE(stride, at + 8); pos += stride; }
  tables.write('system'); tables.writeUInt32LE(1, 36); tables.writeUInt32LE(1, 44);
  tables.writeBigUInt64LE(8n, 52); tables.writeBigUInt64LE(2048n, 64);
  tables.write('default', 76); tables.writeBigUInt64LE(2048n, 124);
  tables.writeUInt32LE(1048576, 132); tables.writeBigUInt64LE(8388608n, 140); tables.write('super', 148);
  Buffer.from(hash(tables), 'hex').copy(h, 48); Buffer.from(hash(h), 'hex').copy(h, 12);
  return Buffer.concat([h, tables]);
}
function topology() {
  return { geometry: { metadataMaxBytes: 65536, metadataSlots: 2, logicalBlockBytes: 4096 },
    blockDevices: [{ name: 'super', sizeBytes: '8388608', firstLogicalSector: '2048', alignmentBytes: 1048576, alignmentOffsetBytes: 0, flags: 0 }],
    groups: [{ name: 'default', maximumBytes: '0', flags: 0 }],
    partitions: [{ name: 'system', firstExtentIndex: 0, numExtents: 1, groupIndex: 0, attributes: 1 }],
    extents: [{ numSectors: '8', targetType: 0, targetData: '2048', targetSource: 0 }] };
}

test('exact source pin is independent evidence and every readiness/hardware/OTA gate starts false', () => {
  assert.equal(STOCK_SOURCE.bytes, 4886405744); assert.equal(STOCK_SOURCE.md5, 'b91dae13bb4cebbfd04b25a38a80556f');
  assert.equal(STOCK_SOURCE.sha256, null); assert.ok(STOCK_SOURCE.url.endsWith(STOCK_SOURCE.filename));
  assert.equal(Object.values(STOCK_CLOSED_GATES).every(v => v === false), true);
  assert.equal(STOCK_PINS.core.revision, '6072de17cd812daf238092695f26a552d3122f8c');
  assert.equal(STOCK_PINS.core.tree, 'a8c5c6b5144cb27cd55cb602c231840dd3d1905e');
  for (const [key, pin] of Object.entries(STOCK_PINS).filter(([k]) => k !== 'schema')) {
    assert.match(pin.revision, /^[a-f0-9]{40}$/, key); assert.match(pin.tree, /^[a-f0-9]{40}$/);
    for (const value of Object.values(pin.anchors)) assert.match(value, /^[a-f0-9]{64}$/);
  }
  const existing = JSON.parse(fs.readFileSync(path.join(project, 'compat/logical-liblp-audit/pins.json')));
  for (const key of ['core', 'extras', 'fmtlib', 'boringssl']) {
    assert.equal(STOCK_PINS[key].revision, existing[key].revision); assert.equal(STOCK_PINS[key].tree, existing[key].tree);
    for (const [file, digest] of Object.entries(existing[key].anchors)) if (STOCK_PINS[key].anchors[file]) assert.equal(STOCK_PINS[key].anchors[file], digest);
  }
});

test('complete archive identity rejects short extra wrong-MD5 and unreviewed changed SHA-256 bytes', () => {
  const identity = { bytes: STOCK_SOURCE.bytes, md5: STOCK_SOURCE.md5, sha256: 'a'.repeat(64) };
  validateArchiveIdentity(identity); validateArchiveIdentity(identity, identity.sha256);
  for (const bad of [{ ...identity, bytes: identity.bytes - 1 }, { ...identity, bytes: identity.bytes + 1 },
    { ...identity, md5: 'b'.repeat(32) }, { ...identity, sha256: null }]) assert.throws(() => validateArchiveIdentity(bad));
  assert.throws(() => validateArchiveIdentity(identity, 'b'.repeat(64)));
  const response = (status = 200, headers = {}) => new Response('fixture', { status, headers: { 'content-length': String(STOCK_SOURCE.bytes), ...headers } });
  validateDownloadHeaders(response());
  for (const r of [response(206), response(200, { 'content-length': '7' }), response(200, { 'content-encoding': 'gzip' }),
    response(200, { 'content-range': `bytes 0-6/${STOCK_SOURCE.bytes}` })]) assert.throws(() => validateDownloadHeaders(r));
});

function transferFixture({ modify, policy: changes, request: customRequest, sink: customSink, transferOptions = {} } = {}) {
  const bytes = Buffer.from('0123456789abcdef0123456789abcdef'), source = { url: 'https://fixture.invalid/exact.tgz', bytes: bytes.length,
    md5: createHash('md5').update(bytes).digest('hex') };
  const summary = {}, records = [], calls = [], writes = [], progress = [], counts = new Map();
  const policy = { ...STOCK_TRANSFER, rangeBytes: 8, retryDelayMs: 0, ...changes };
  const etag = '"fixture-v1"', modified = 'Thu, 29 Apr 2021 08:21:47 GMT';
  const request = async (url, options) => {
    assert.equal(url, source.url); assert.equal(options.redirect, 'manual'); assert.equal(options.headers['accept-encoding'], 'identity');
    const match = options.headers.Range?.match(/^bytes=(\d+)-(\d+)$/), start = match ? Number(match[1]) : null, end = match ? Number(match[2]) : null;
    const key = `${options.method}:${start}`, attempt = (counts.get(key) ?? 0) + 1; counts.set(key, attempt);
    calls.push({ method: options.method, start, end });
    if (start !== null) assert.equal(options.headers['If-Match'], etag);
    const response = options.method === 'HEAD'
      ? new Response(null, { status: 200, headers: { 'content-length': String(bytes.length), etag, 'last-modified': modified } })
      : new Response(bytes.subarray(start, end + 1), { status: 206, headers: { 'content-length': String(end - start + 1),
        'content-range': `bytes ${start}-${end}/${bytes.length}`, etag, 'last-modified': modified } });
    return modify ? modify({ response, start, end, attempt, options, bytes, source }) : response;
  };
  return { source, bytes, summary, records, calls, writes, progress,
    run: reviewedSha => transferArchiveRanges(source, reviewedSha ?? '', customSink ?? ((data, start) => writes.push({ bytes: Buffer.from(data), start })),
      { request: customRequest ?? request, summary, records, policy, progress: row => progress.push(row), ...transferOptions }) };
}

test('range transfer authenticates complete ordered bytes and retains bounded header/request/progress evidence', async () => {
  const fixture = transferFixture(), result = await fixture.run(hash(fixture.bytes));
  assert.equal(result.sha256, hash(fixture.bytes)); assert.equal(result.md5, fixture.source.md5);
  assert.deepEqual(fixture.writes.map(w => w.start), [0, 8, 16, 24]);
  assert.deepEqual(Buffer.concat(fixture.writes.map(w => w.bytes)), fixture.bytes);
  assert.equal(fixture.summary.authenticated, true); assert.equal(fixture.summary.status, 'complete-authenticated');
  assert.equal(fixture.summary.requests, 5); assert.equal(fixture.summary.committedBytes, 32);
  assert.equal(fixture.summary.receivedBytes, 32); assert.equal(fixture.summary.retries, 0);
  assert.equal(fixture.records[1].headers['content-range'], 'bytes 0-7/32');
  assert.deepEqual(fixture.progress.map(p => p.event), ['start', ...Array(4).fill('range-committed'), 'authenticated']);
});

test('truncated and failed range bodies discard uncommitted bytes then resume at the same exact offset', async () => {
  for (const boundary of ['truncated', 'network']) {
    const fixture = transferFixture({ modify: ({ response, start, attempt }) => {
      if (start !== 8 || attempt !== 1) return response;
      return new Response(new ReadableStream({ start(controller) { controller.enqueue(Buffer.from('89a')); },
        pull(controller) { if (boundary === 'network') controller.error(Object.assign(new TypeError('injected socket reset'), { code: 'ECONNRESET' })); else controller.close(); } }),
      { status: 206, headers: response.headers });
    } });
    const result = await fixture.run(); assert.equal(result.sha256, hash(fixture.bytes));
    assert.deepEqual(fixture.calls.filter(c => c.method === 'GET').map(c => c.start), [0, 8, 8, 16, 24]);
    assert.deepEqual(fixture.writes.map(w => w.start), [0, 8, 16, 24]);
    assert.equal(fixture.summary.discardedBytes, 3); assert.equal(fixture.summary.retries, 1);
    assert.equal(fixture.summary.receivedBytes, 35); assert.equal(fixture.summary.committedBytes, 32);
  }
});

test('ranged transfer rejects whole-200 fallback wrong spans lengths encoding overflow and changing identity without retrying', async () => {
  const cases = [
    ['status', r => new Response('bad', { status: 200, headers: r.headers })],
    ['content-range', r => { r.headers.set('content-range', 'bytes 1-8/32'); return r; }],
    ['total', r => { r.headers.set('content-range', 'bytes 0-7/33'); return r; }],
    ['content-length', r => { r.headers.set('content-length', '7'); return r; }],
    ['encoding', r => { r.headers.set('content-encoding', 'gzip'); return r; }],
    ['etag', r => { r.headers.set('etag', '"changed"'); return r; }],
    ['modified', r => { r.headers.set('last-modified', 'Fri, 30 Apr 2021 08:21:47 GMT'); return r; }],
    ['response-url', r => { Object.defineProperty(r, 'url', { value: 'https://mirror.invalid/changed' }); return r; }],
    ['overflow', r => new Response('012345678', { status: 206, headers: r.headers })],
  ];
  for (const [label, change] of cases) {
    const fixture = transferFixture({ modify: ({ response, start }) => start === 0 ? change(response) : response });
    await assert.rejects(fixture.run(), /Exact HTTP 206|validator changed|exceeds|exact reviewed source/);
    assert.equal(fixture.summary.authenticated, false, label); assert.equal(fixture.summary.committedBytes, 0, label);
    assert.equal(fixture.summary.retries, 0, label); assert.equal(fixture.summary.requests, 2, label);
  }
});

test('metadata/redirect rejection cancels bodies and never follows an unreviewed origin or accepts a weak validator', async () => {
  for (const location of ['https://mirror.invalid/exact.tgz', `${STOCK_SOURCE.url}?token=unreviewed`]) {
    let cancelled = false;
    const fixture = transferFixture({ modify: () => new Response(new ReadableStream({ cancel() { cancelled = true; } }), { status: 302, headers: { location } }) });
    await assert.rejects(fixture.run(), /Unreviewed archive redirect/);
    assert.equal(cancelled, true); assert.equal(fixture.summary.requests, 1); assert.equal(fixture.summary.committedBytes, 0);
    assert.equal(fixture.records[0].redirectAllowed, false);
    assert.equal(JSON.stringify(fixture.records).includes('token='), false);
  }
  const weak = transferFixture({ modify: ({ response }) => { response.headers.set('etag', 'W/"weak"'); return response; } });
  await assert.rejects(weak.run(), /strong ETag/); assert.equal(weak.calls.length, 1);
  const loop = transferFixture({ modify: ({ source }) => new Response(null, { status: 302, headers: { location: source.url } }) });
  await assert.rejects(loop.run(), /redirect ceiling/); assert.equal(loop.summary.redirects, 3); assert.equal(loop.calls.length, 4);
});

test('transient HTTP and idle failures retry conservatively while header/request/whole budgets stay distinct and bounded', async () => {
  const transient = transferFixture({ modify: ({ response, start, attempt }) => start === 0 && attempt === 1 ? new Response(null, { status: 503 }) : response });
  await transient.run(); assert.equal(transient.summary.errors.HTTP_TRANSIENT, 1); assert.equal(transient.summary.retries, 1);
  for (const [label, changes, request] of [
    ['HEADERS_TIMEOUT', { headersMs: 10, attemptsPerRange: 2 }, () => new Promise(() => {})],
    ['WHOLE_BUDGET', { wholeMs: 10, headersMs: 1000, attemptsPerRange: 2 }, () => new Promise(() => {})],
    ['IDLE_TIMEOUT', { idleMs: 10, attemptsPerRange: 2 }, null],
    ['REQUEST_TIMEOUT', { requestMs: 10, idleMs: 1000, attemptsPerRange: 2 }, null],
  ]) {
    const clock = virtualClock();
    const fixture = transferFixture({ policy: changes, request, transferOptions: { now: clock.now, timers: clock.timers, pause: async () => {} },
      modify: ({ response, start }) => start === null ? response
      : new Response(new ReadableStream({ start() {} }), { status: 206, headers: response.headers }) });
    await assert.rejects(fixture.run(), /expired|whole-transfer budget|budget exhausted/);
    assert.equal(fixture.summary.failure.code, label); assert.equal(fixture.summary.authenticated, false);
    assert.equal(fixture.summary.committedBytes, 0); assert.ok(fixture.records.length <= 3);
  }
  const ceiling = transferFixture({ policy: { requests: 1 } });
  await assert.rejects(ceiling.run(), /request ceiling/); assert.equal(ceiling.summary.requests, 1);
});

test('archive checksum and local sink failures stay unauthenticated even after complete body receipt', async () => {
  const wrongMd5 = transferFixture(); wrongMd5.source.md5 = '0'.repeat(32);
  await assert.rejects(wrongMd5.run(), /published MD5/); assert.equal(wrongMd5.summary.authenticated, false);
  assert.equal(wrongMd5.summary.observedCompleteIdentity.sha256, hash(wrongMd5.bytes));
  const wrongSha = transferFixture(); await assert.rejects(wrongSha.run('0'.repeat(64)), /reviewed SHA-256/);
  assert.equal(wrongSha.summary.authenticated, false);
  const sink = transferFixture({ sink() { throw new Error('injected ordinary sink failure'); } });
  await assert.rejects(sink.run(), /ordinary sink failure/); assert.equal(sink.summary.committedBytes, 0); assert.equal(sink.summary.retries, 0);
});

function virtualClock() {
  const clock = { value: 0, now: () => clock.value };
  clock.timers = { setTimeout(callback, ms) {
    return setImmediate(() => { clock.value += Math.max(0, ms); callback(); });
  }, clearTimeout: clearImmediate };
  return clock;
}

function readerReply(response, read, cancel = async () => {}) {
  return { status: response.status, url: response.url, headers: response.headers, body: { getReader: () => ({ read, cancel }) } };
}

test('genuine cancellation rejection/timeout blocks completion and keeps primary HTTP cause with request-attributed cleanup', async () => {
  for (const boundary of ['reject', 'undefined-rejection', 'timeout']) {
    const clock = virtualClock(), fixture = transferFixture({ transferOptions: { now: clock.now, timers: clock.timers },
      modify: ({ response, start }) => start === null ? response : new Response(new ReadableStream({ cancel() {
        if (boundary === 'reject') throw new Error('genuine cancellation rejection');
        if (boundary === 'undefined-rejection') return Promise.reject(undefined);
        return new Promise(() => {});
      } }), { status: 503 }) });
    await assert.rejects(fixture.run(), /HTTP 503/);
    assert.equal(fixture.summary.failure.code, 'HTTP_TRANSIENT'); assert.equal(fixture.summary.cleanupFailures, 1);
    assert.equal(fixture.summary.retries, 0); assert.equal(fixture.summary.authenticated, false);
    assert.equal(fixture.summary.partialFileTrusted, false); assert.equal(fixture.summary.errors.CLEANUP_FAILED, 1);
    assert.equal(fixture.records.at(-1).cleanup.status, 'unconfirmed');
    assert.equal(fixture.records.at(-1).error.code, 'HTTP_TRANSIENT');
  }
});

test('expected errored-reader cancellation rejection retains transport retry and does not count as unresolved cleanup', async () => {
  const failure = new TypeError('terminated', { cause: Object.assign(new Error('reset'), { code: 'ECONNRESET' }) });
  const fixture = transferFixture({ modify: ({ response, start, attempt }) => start === 0 && attempt === 1
    ? new Response(new ReadableStream({ start(c) { c.error(failure); } }), { status: 206, headers: response.headers }) : response });
  await fixture.run(); assert.equal(fixture.summary.authenticated, true);
  assert.equal(fixture.summary.cleanupFailures, 0); assert.equal(fixture.summary.expectedCleanupRejections, 1);
  assert.equal(fixture.summary.retries, 1); assert.equal(fixture.records[1].cleanup.status, 'expected-stream-rejection');
  const clock = virtualClock(), aborted = transferFixture({ policy: { requestMs: 10, idleMs: 1000, wholeMs: 200 },
    transferOptions: { now: clock.now, timers: clock.timers },
    modify: ({ response, start, attempt }) => start === 0 && attempt === 1
      ? readerReply(response, () => new Promise(() => {}), async () => { throw new DOMException('already aborted', 'AbortError'); }) : response });
  await aborted.run(); assert.equal(aborted.summary.authenticated, true); assert.equal(aborted.summary.retries, 1);
  assert.equal(aborted.summary.expectedCleanupRejections, 1); assert.equal(aborted.summary.cleanupFailures, 0);
});

test('actual earliest attempt deadline at 180 permits retry before the whole deadline at 200 with valid idle cadence', async () => {
  const clock = virtualClock(); let reads = 0;
  const fixture = transferFixture({ policy: { rangeBytes: 32, wholeMs: 200, requestMs: 180, headersMs: 30, idleMs: 60 },
    transferOptions: { now: clock.now, timers: clock.timers, pause: async () => {} },
    modify: ({ response, start, attempt, bytes }) => {
      if (start === null) return response;
      if (attempt === 1) return readerReply(response, async () => {
        const times = [50, 100, 155];
        if (reads < times.length) { clock.value = times[reads++]; return { done: false, value: bytes.subarray(reads - 1, reads) }; }
        return new Promise(() => {});
      });
      let n = 0;
      return readerReply(response, async () => { clock.value = 181 + n; return n++ === 0 ? { done: false, value: bytes } : { done: true }; });
    } });
  await fixture.run();
  assert.equal(fixture.records[1].error.code, 'REQUEST_TIMEOUT'); assert.equal(fixture.records[1].elapsedEndMs, 180);
  assert.equal(fixture.summary.retries, 1); assert.equal(fixture.summary.authenticated, true);
  assert.ok(fixture.summary.elapsedMs < 200); assert.equal(fixture.summary.errors.WHOLE_BUDGET, undefined);
});

test('final read, cleanup, sink, hashing and progress cannot authenticate after a whole/attempt boundary', async () => {
  for (const boundary of ['read', 'cleanup', 'sink', 'update', 'digest', 'progress', 'whole-read', 'whole-sink']) {
    const clock = virtualClock();
    const wholeOnly = boundary.startsWith('whole-'), wholeEnd = wholeOnly ? STOCK_TRANSFER.wholeMs : 200;
    const fixture = transferFixture({ policy: { rangeBytes: 32, wholeMs: wholeEnd, requestMs: wholeOnly ? wholeEnd + 1000 : 180,
      headersMs: 30, idleMs: wholeOnly ? wholeEnd + 1000 : 60 },
      sink: boundary === 'sink' || boundary === 'whole-sink' ? () => { clock.value = wholeEnd + 1; } : undefined,
      transferOptions: { now: clock.now, timers: clock.timers, pause: async () => {},
        hashFactory: name => {
          const inner = createHash(name);
          return { update(bytes) { inner.update(bytes); if (boundary === 'update') clock.value = 201; },
            digest(format) { const value = inner.digest(format); if (boundary === 'digest') clock.value = 201; return value; } };
        }, progress: event => { if (boundary === 'progress' && event.event === 'authenticated') clock.value = 201; } },
      modify: ({ response, start, bytes }) => {
        if (start === null) return response;
        let n = 0;
        return readerReply(response, async () => {
          if (n++ === 0) return { done: false, value: bytes };
          if (boundary === 'read' || boundary === 'whole-read') clock.value = wholeEnd + 1;
          return { done: true };
        }, async () => { if (boundary === 'cleanup') clock.value = 201; });
      } });
    await assert.rejects(fixture.run(), /expired|whole-transfer budget/);
    assert.equal(fixture.summary.authenticated, false, boundary); assert.equal(fixture.summary.partialFileTrusted, false, boundary);
    assert.equal(fixture.summary.status, 'failed', boundary);
    if (wholeOnly) assert.equal(fixture.summary.failure.code, 'WHOLE_BUDGET', boundary);
  }
  const lateProgress = transferFixture({ transferOptions: { progress(event) {
    if (event.event === 'authenticated' || event.event === 'failed') throw new Error('late progress failure');
  } } });
  await assert.rejects(lateProgress.run(), /late progress failure/); assert.equal(lateProgress.summary.authenticated, false);
  assert.equal(lateProgress.summary.partialFileTrusted, false); assert.match(lateProgress.summary.progressError, /late progress failure/);
});

test('cleanup wait is clipped by the actual attempt/whole deadline without an independent extra budget', async () => {
  for (const kind of ['whole', 'attempt']) {
    const clock = virtualClock(), end = kind === 'whole' ? 200 : 180;
    const fixture = transferFixture({ policy: { rangeBytes: 32, wholeMs: 200, requestMs: kind === 'whole' ? 1000 : 180, idleMs: 1000 },
      transferOptions: { now: clock.now, timers: clock.timers }, modify: ({ response, start, bytes }) => {
        if (start === null) return response;
        let n = 0;
        return readerReply(response, async () => { clock.value = end - 5; return n++ ? { done: true } : { done: false, value: bytes }; }, () => new Promise(() => {}));
      } });
    await assert.rejects(fixture.run(), /cancellation was not confirmed/);
    assert.equal(clock.value, end); assert.equal(fixture.summary.cleanupFailures, 1); assert.equal(fixture.summary.authenticated, false);
    assert.equal(fixture.records.at(-1).cleanup.causes[1].code, kind === 'whole' ? 'WHOLE_BUDGET' : 'REQUEST_TIMEOUT');
  }
});

test('only recognized fetch/read transient cause chains retry; permanent TLS, unknown errors and non-byte chunks are terminal', async () => {
  for (const code of ['CERT_HAS_EXPIRED', 'ERR_TLS_CERT_ALTNAME_INVALID', 'UNREVIEWED_CODE']) {
    const failure = new TypeError('fetch failed', { cause: Object.assign(new Error('underlying cause'), { code }) });
    const fixture = transferFixture({ request: async () => { throw failure; } });
    await assert.rejects(fixture.run(), /fetch failed/); assert.equal(fixture.summary.retries, 0);
    assert.equal(fixture.summary.requests, 1); assert.equal(fixture.records[0].error.causes[2].code, code);
    assert.equal(fixture.records[0].error.code, code === 'UNREVIEWED_CODE' ? 'TRANSPORT_UNCLASSIFIED' : 'TRANSPORT_PERMANENT');
  }
  const local = transferFixture({ modify: ({ response, start }) => start === null ? response
    : readerReply(response, async () => ({ done: false, value: {} })) });
  await assert.rejects(local.run(), /non-byte chunk/); assert.equal(local.summary.retries, 0);
  assert.equal(local.records.at(-1).error.code, 'BODY_CHUNK_TYPE');
  const transient = transferFixture({ modify: ({ response, start, attempt }) => {
    if (start === 0 && attempt === 1) throw new TypeError('fetch failed', { cause: Object.assign(new Error('reset'), { code: 'ECONNRESET' }) });
    return response;
  } });
  await transient.run(); assert.equal(transient.summary.retries, 1); assert.equal(transient.summary.errors.TRANSPORT_TRANSIENT, 1);
});

test('optional Last-Modified must be an actual canonical HTTP date, not a JavaScript date shorthand', async () => {
  for (const value of ['', '0', '2021-04-29', 'Fri, 29 Apr 2021 08:21:47 GMT']) {
    const fixture = transferFixture({ modify: ({ response }) => { response.headers.set('last-modified', value); return response; } });
    await assert.rejects(fixture.run(), /valid optional Last-Modified/); assert.equal(fixture.summary.requests, 1);
  }
});

function downloadFileFixture({ lateDetail, exhaustDetail = false, removalFails = false, cancellationFails = false, crossDeadline } = {}) {
  const bytes = Buffer.from('tiny'), source = { url: 'https://fixture.invalid/tiny', bytes: bytes.length, md5: createHash('md5').update(bytes).digest('hex') };
  const summary = {}, detailFiles = new Map(), diagnostics = [], clock = virtualClock();
  let file = Buffer.alloc(0), detailAttempts = 0;
  const run = () => downloadStockArchiveFile('/fixture/inputs/partial', hash(bytes), { summary, evidence: '/fixture/evidence' }, {
    source, now: clock.now, policy: { ...STOCK_TRANSFER, wholeMs: 200, requestMs: 180 },
    transferOptions: { timers: clock.timers, pause: async () => {} },
    validatePaths() {}, checkDisk() {}, createFile: () => 1, fileInfo: () => ({ size: file.length }),
    append(fd, data) { file = Buffer.concat([file, data]); }, progress() {},
    io: { fsyncSync() { if (crossDeadline === 'fsync') clock.value = 201; }, fchmodSync() {},
      closeSync() { if (crossDeadline === 'file-close') clock.value = 201; } },
    request: async (url, options) => {
      assert.equal(url, source.url);
      if (options.method === 'GET' && cancellationFails) return new Response(new ReadableStream({ cancel() { throw new Error('genuine cancellation rejection'); } }), { status: 503 });
      return new Response(options.method === 'HEAD' ? null : bytes, { status: options.method === 'HEAD' ? 200 : 206,
        headers: { 'content-length': String(bytes.length), etag: '"fixture"', ...(options.method === 'GET' ? { 'content-range': 'bytes 0-3/4' } : {}) } });
    },
    evidenceOptions: { writeDetail(filename, text, created) {
      detailAttempts++; assert.ok(Buffer.byteLength(text) <= 2 * 1024 ** 2);
      assert.equal(detailFiles.has(filename), false, 'every recovery write must exclusively create a fresh file');
      detailFiles.set(filename, text); created({ dev: 1, ino: detailAttempts });
      if (crossDeadline === 'evidence-write' && detailAttempts === 1) clock.value = 201;
      if (lateDetail && (detailAttempts === 1 || exhaustDetail)) throw new Error(`injected detail ${lateDetail} failure`);
    }, removeDetail(filename) {
      if (removalFails) throw new Error('injected detail removal failure '.repeat(1000));
      detailFiles.delete(filename);
    }, diagnostic: message => diagnostics.push(message) },
  });
  return { summary, detailFiles, diagnostics, run, attempts: () => detailAttempts };
}

test('production downloader rejects genuine cancellation failure and never returns a trusted partial', async () => {
  const fixture = downloadFileFixture({ cancellationFails: true });
  await assert.rejects(fixture.run(), /HTTP 503/);
  assert.equal(fixture.summary.authenticated, false); assert.equal(fixture.summary.partialFileTrusted, false);
  const detail = JSON.parse([...fixture.detailFiles.values()][0]);
  assert.equal(detail.summary.status, 'failed'); assert.equal(detail.summary.cleanupFailures, 1);
  assert.equal(detail.requests.at(-1).cleanup.status, 'unconfirmed');
});

test('production detail write/flush/close failures replace retained success with confirmed failed detail and matching hash', async () => {
  for (const lateDetail of ['write-then-throw', 'flush', 'close']) {
    const fixture = downloadFileFixture({ lateDetail });
    await assert.rejects(fixture.run(), /injected detail/);
    assert.equal(fixture.attempts(), 2); assert.equal(fixture.summary.status, 'failed');
    assert.equal(fixture.summary.authenticated, false); assert.equal(fixture.summary.partialFileTrusted, false);
    const text = [...fixture.detailFiles.values()][0], detail = JSON.parse(text);
    assert.equal(detail.summary.status, 'failed'); assert.equal(detail.summary.authenticated, false);
    assert.equal(detail.summary.partialFileTrusted, false); assert.equal(fixture.summary.evidence.confirmed, true);
    assert.equal(fixture.summary.evidence.status, detail.summary.status); assert.equal(fixture.summary.evidence.sha256, hash(text));
    assert.equal(fixture.summary.evidence.bytes, Buffer.byteLength(text));
  }
});

test('unconfirmed exhausted detail is removed or explicitly marked possibly stale without a claimed digest', async () => {
  for (const removalFails of [false, true]) {
    const fixture = downloadFileFixture({ lateDetail: 'close', exhaustDetail: true, removalFails });
    await assert.rejects(fixture.run(), /injected detail close/);
    assert.equal(fixture.summary.authenticated, false); assert.equal(fixture.summary.partialFileTrusted, false);
    assert.equal(fixture.detailFiles.size, removalFails ? 1 : 0); assert.equal(fixture.diagnostics.length, 1);
    assert.ok(fixture.diagnostics[0].length <= 600);
    if (removalFails) {
      assert.equal(fixture.summary.evidence.confirmed, false); assert.equal(fixture.summary.evidence.sha256, undefined);
      assert.match(fixture.diagnostics[0], /partial or stale file may remain/);
      assert.equal(fixture.summary.evidenceOutputFailures.at(-1).operation, 'removal');
    } else {
      assert.equal(fixture.summary.evidence, undefined); assert.match(fixture.diagnostics[0], /owned partial or stale file was removed/);
    }
    assert.ok(fixture.summary.evidenceOutputFailures.every(f => f.message.length <= 300));
  }
});

test('file finalization and evidence completion crossing the deadline remain blocked and persist failed detail', async () => {
  for (const crossDeadline of ['fsync', 'file-close', 'evidence-write']) {
    const fixture = downloadFileFixture({ crossDeadline });
    await assert.rejects(fixture.run(), /expired/); assert.equal(fixture.summary.authenticated, false);
    assert.equal(fixture.summary.partialFileTrusted, false);
    const text = [...fixture.detailFiles.values()][0]; assert.equal(JSON.parse(text).summary.status, 'failed');
    assert.equal(fixture.summary.evidence.status, 'failed'); assert.equal(fixture.summary.evidence.sha256, hash(text));
    if (crossDeadline === 'evidence-write') assert.equal(fixture.attempts(), 2);
  }
});

test('default detail persistence enforces canonical ordinary exclusive no-follow single-link bounded output', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'stock-detail-output-'));
  const fresh = () => ({ status: 'complete-authenticated', authenticated: true, partialFileTrusted: true });
  const options = { diagnostic() {} };
  try {
    const directory = path.join(root, 'evidence'); fs.mkdirSync(directory);
    const state = fresh(); assert.equal(persistTransferEvidence(state, [], directory, undefined, options), undefined);
    const filename = path.join(directory, 'archive-transfer.json'), text = fs.readFileSync(filename);
    assert.equal(state.evidence.sha256, hash(text)); assert.equal(fs.statSync(filename).nlink, 1);
    fs.unlinkSync(filename);
    const outside = path.join(root, 'untouched.txt'); fs.writeFileSync(outside, 'untouched');
    fs.symlinkSync(outside, filename);
    assert.ok(persistTransferEvidence(fresh(), [], directory, undefined, options));
    assert.equal(fs.readFileSync(outside, 'utf8'), 'untouched'); assert.equal(fs.lstatSync(filename).isSymbolicLink(), true);
    fs.unlinkSync(filename); fs.linkSync(outside, filename);
    assert.ok(persistTransferEvidence(fresh(), [], directory, undefined, options));
    assert.equal(fs.readFileSync(outside, 'utf8'), 'untouched'); fs.unlinkSync(filename);
    const alias = path.join(root, 'alias'); fs.symlinkSync(directory, alias);
    assert.ok(persistTransferEvidence(fresh(), [], alias, undefined, options)); assert.equal(fs.existsSync(filename), false);
    const oversized = { ...fresh(), diagnostic: 'x'.repeat(2 * 1024 ** 2) };
    assert.ok(persistTransferEvidence(oversized, [], directory, undefined, options)); assert.equal(fs.existsSync(filename), false);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('successful short detail write followed by normal write retains exact UTF-8 JSON through both real exported helpers', async t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'stock-positive-short-write-')), results = [];
  try {
    for (const mode of ['persistTransferEvidence', 'downloadStockArchiveFile']) {
      const directory = path.join(root, mode), evidence = path.join(directory, 'evidence'), inputs = path.join(directory, 'inputs');
      fs.mkdirSync(evidence, { recursive: true }); fs.mkdirSync(inputs);
      const summary = mode === 'persistTransferEvidence'
        ? { status: 'complete-authenticated', authenticated: true, partialFileTrusted: true, fixtureNote: 'UTF-8: é 漢字' } : {};
      const originalWrite = fsDefault.writeSync, calls = [];
      let intended, injected = false, returned;
      fsDefault.writeSync = function(fd, data, offset, length, position) {
        const text = typeof data === 'string' ? data : Buffer.isBuffer(data) ? data.toString('utf8') : '';
        if (!text.includes('"summary"') || !text.includes('"requests"')) return originalWrite(fd, data, offset, length, position);
        let count;
        if (!injected) {
          injected = true; intended = Buffer.from(data, 'utf8');
          count = originalWrite(fd, intended, 0, 32, typeof data === 'string' ? offset : position);
        } else count = originalWrite(fd, data, offset, length, position);
        calls.push({ buffer: Buffer.isBuffer(data), offset, suppliedLength: length, returned: count }); return count;
      };
      syncBuiltinESMExports();
      try {
        if (mode === 'persistTransferEvidence') returned = persistTransferEvidence(summary, [], evidence, undefined, { diagnostic() {} });
        else {
          const bytes = Buffer.from('ordinary-tiny'), source = { url: 'https://fixture.invalid/ordinary.txt', bytes: bytes.length,
            md5: createHash('md5').update(bytes).digest('hex') };
          returned = await downloadStockArchiveFile(path.join(inputs, 'ordinary.txt'), hash(bytes), { summary, evidence }, {
            source, now: () => 0, policy: { ...STOCK_TRANSFER, retryDelayMs: 0 }, checkDisk() {}, progress() {},
            request: async (url, options) => {
              assert.equal(url, source.url);
              return new Response(options.method === 'HEAD' ? null : bytes, { status: options.method === 'HEAD' ? 200 : 206,
                headers: { etag: '"positive-short-write"', 'content-length': String(bytes.length),
                  ...(options.method === 'GET' ? { 'content-range': `bytes 0-${bytes.length - 1}/${bytes.length}` } : {}) } });
            },
          });
          assert.equal(returned.sha256, hash(bytes)); assert.deepEqual(fs.readFileSync(path.join(inputs, 'ordinary.txt')), bytes);
        }
      } finally { fsDefault.writeSync = originalWrite; syncBuiltinESMExports(); }
      if (mode === 'persistTransferEvidence') assert.equal(returned, undefined);
      assert.equal(injected, true); assert.equal(calls.length, 2); assert.equal(calls[0].returned, 32);
      assert.equal(calls[1].offset, 32); assert.equal(calls[1].returned, intended.length - 32);
      assert.ok(calls.every(call => call.buffer));
      const actual = fs.readFileSync(path.join(evidence, 'archive-transfer.json')), detail = JSON.parse(actual);
      assert.deepEqual(actual, intended); assert.equal(summary.evidence.bytes, actual.length);
      assert.equal(summary.evidence.sha256, hash(actual)); assert.equal(summary.evidence.confirmed, true);
      for (const state of [summary, detail.summary]) {
        assert.equal(state.status, 'complete-authenticated'); assert.equal(state.authenticated, true); assert.equal(state.partialFileTrusted, true);
      }
      assert.equal(summary.evidence.status, detail.summary.status);
      if (mode === 'persistTransferEvidence') assert.equal(detail.summary.fixtureNote, 'UTF-8: é 漢字');
      results.push({ mode, sourceBodiesUnmodified: true, shortWriteBytes: 32, calls, intendedBytes: intended.length,
        actualBytes: actual.length, claimedBytes: summary.evidence.bytes, actualSha256: hash(actual), claimedSha256: summary.evidence.sha256,
        retainedJsonValid: true, exactBytesMatched: true, trustedFixtureConfirmed: true });
    }
    t.diagnostic(`STOCK_SHORT_WRITE_REGRESSION ${JSON.stringify({ scope: 'Tiny invented ordinary bytes only; no archive GET/native/device result', results })}`);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('tiny loopback HTTP fixture exercises actual fetch range framing without any archive network access', async () => {
  const data = Buffer.from('tiny-network-fixture'), etag = '"tiny-identity"';
  const server = createServer((req, res) => {
    if (req.method === 'HEAD') { res.writeHead(200, { 'content-length': data.length, etag }); res.end(); return; }
    const [, a, b] = req.headers.range.match(/^bytes=(\d+)-(\d+)$/), start = Number(a), end = Number(b);
    assert.equal(req.headers['if-match'], etag);
    res.writeHead(206, { 'content-length': end - start + 1, 'content-range': `bytes ${start}-${end}/${data.length}`, etag });
    res.end(data.subarray(start, end + 1));
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try {
    const source = { url: `http://127.0.0.1:${server.address().port}/fixture`, bytes: data.length, md5: createHash('md5').update(data).digest('hex') };
    const summary = {}, chunks = [];
    await transferArchiveRanges(source, hash(data), bytes => chunks.push(Buffer.from(bytes)), { request: fetch, summary, records: [],
      policy: { ...STOCK_TRANSFER, rangeBytes: 7, headersMs: 1000, requestMs: 1000, wholeMs: 5000 } });
    assert.deepEqual(Buffer.concat(chunks), data); assert.equal(summary.authenticated, true);
  } finally { server.closeAllConnections(); await new Promise(resolve => server.close(resolve)); }
});

test('safe tar inventory consumes all members records raw/resolved names and hashes exact bounded JSONL', async () => {
  const bytes = tar([{ name: 'release/', type: '5' }, { name: 'release/images/', type: '5' },
    { name: 'release/images/super.img', bytes: Buffer.from('unobserved fixture') }, { name: 'release/flash_all.sh', bytes: Buffer.from('NEVER EXECUTE') }]);
  const seen = [];
  const result = await scan(bytes, { begin: row => { seen.push(row.name); }, data: () => {} });
  assert.equal(result.entries.length, 4); assert.equal(result.tarIntegrityVerified, true); assert.equal(result.tarBytes, bytes.length);
  const jsonl = result.entries.map(row => `${JSON.stringify(row)}\n`).join('');
  assert.equal(result.sha256, hash(jsonl)); assert.equal(result.inventoryBytes, Buffer.byteLength(jsonl));
  assert.deepEqual(seen, ['release', 'release/images', 'release/images/super.img', 'release/flash_all.sh']);
});

test('tar traversal absolute names ambiguous normalization shadowed parents and duplicate normalized names fail', async () => {
  for (const name of ['../x', '/x', 'a/../../x', 'a/./x', 'a//x', 'a\\x', 'C:/x']) {
    assert.throws(() => safeTarName(name)); await assert.rejects(scan(tar([{ name }])));
  }
  for (const members of [[{ name: 'a' }, { name: './a' }], [{ name: 'a' }, { name: 'a' }],
    [{ name: 'a' }, { name: 'a/b' }], [{ name: 'a/b' }, { name: 'a' }], [{ name: 'a/', type: '5' }, { name: 'a', type: '5' }]]) {
    await assert.rejects(scan(tar(members)), /Duplicate|descends|shadows/);
  }
});

test('tar rejects symlinks hardlinks devices FIFOs GNU sparse and unsupported extensions without extracting', async () => {
  for (const type of ['1', '2', '3', '4', '6', '7', 'S', 'K']) await assert.rejects(scan(tar([{ name: 'unsafe', type }])), /forbidden/);
  await assert.rejects(scan(tar([{ name: 'ordinary', link: 'target' }])), /link targets/);
  await assert.rejects(scan(tar([{ name: 'nonempty-directory', type: '5', bytes: Buffer.from('x') }])), /directory/);
});

test('local PAX and GNU long names resolve once; traversal duplicates sparse keys size overrides and global paths fail', async () => {
  const p = pax('path', 'release/images/super_empty.img');
  const result = await scan(tar([{ name: 'PaxHeaders/member', type: 'x', bytes: p }, { name: 'short', bytes: Buffer.from('x') }]));
  assert.equal(result.entries[1].rawName, 'short'); assert.equal(result.entries[1].name, 'release/images/super_empty.img');
  const long = await scan(tar([{ name: '././@LongLink', type: 'L', bytes: Buffer.from('release/images/super.img\0') }, { name: 'short' }]));
  assert.equal(long.entries[1].name, 'release/images/super.img');
  for (const bytes of [pax('path', '../escape'), pax('GNU.sparse.map', '0,4096'), pax('linkpath', 'x'),
    Buffer.concat([pax('path', 'a'), pax('path', 'b')]), Buffer.from('999 path=bad\n'), pax('size', '10')]) {
    await assert.rejects(scan(tar([{ name: 'PaxHeader', type: 'x', bytes }, { name: 'short', bytes: Buffer.from('x') }])));
  }
  await assert.rejects(scan(tar([{ name: 'Global', type: 'g', bytes: p }, { name: 'short' }])), /global/);
  await assert.rejects(scan(tar([{ name: 'Pax', type: 'x', bytes: pax('path', 'a') }, { name: 'short' }, { name: 'a' }])), /Duplicate/);
  await assert.rejects(scan(tar([{ name: 'Pax', type: 'x', bytes: p }])), /orphaned/);
  assert.throws(() => parsePax(Buffer.alloc(STOCK_LIMITS.extensionBytes + 1)), /oversized/);
});

test('gzip/tar integrity rejects truncated data bad header checksums hidden appended archives nonzero padding and bombs', async () => {
  const plain = tar([{ name: 'a', bytes: Buffer.from('x') }]);
  const good = gzipSync(plain), gunzip = createGunzip(); Readable.from([good]).pipe(gunzip);
  assert.equal((await scanTar(gunzip)).tarIntegrityVerified, true);
  for (const zipped of [good.subarray(0, -1), Buffer.concat([good.subarray(0, -8), Buffer.alloc(8)])]) {
    const decoder = createGunzip(); Readable.from([zipped]).pipe(decoder); await assert.rejects(scanTar(decoder));
  }
  const badHeader = Buffer.from(plain); badHeader[0] ^= 1; await assert.rejects(scan(badHeader), /checksum/);
  const badPadding = Buffer.from(plain); badPadding[513] = 1; await assert.rejects(scan(badPadding), /padding/);
  await assert.rejects(scan(plain.subarray(0, -512)), /Truncated/);
  await assert.rejects(scan(Buffer.concat([plain, tar([{ name: 'hidden' }])])), /after tar end/);
  await assert.rejects(scan(plain, { limits: { ...STOCK_LIMITS, tarBytes: 1024 } }), /ceiling/);
  await assert.rejects(scan(plain, { limits: { ...STOCK_LIMITS, memberBytes: 0 } }), /oversized/);
  await assert.rejects(scan(plain, { limits: { ...STOCK_LIMITS, inventoryBytes: 10 } }), /inventory/);
  await assert.rejects(scan(tar([{ name: 'bomb', bytes: Buffer.alloc(0), size: 16 * 1024 ** 3 + 1 }])), /oversized/);
});

// Exercise the private production gzip pass through its orchestration boundary.
// Only download authentication is invented; the tiny file cannot meet the fixed
// production archive identity, so final integrity/readiness must remain blocked.
async function ordinaryGzipFixture(t, compressed, { closeError } = {}) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'stock-gzip-close-'));
  const locations = { root, ...Object.fromEntries(['inputs', 'evidence', 'reports'].map(name => [name, path.join(root, name)])) };
  for (const directory of [locations.inputs, locations.evidence, locations.reports]) fs.mkdirSync(directory);
  const filename = path.join(locations.inputs, STOCK_SOURCE.filename); fs.writeFileSync(filename, compressed, { flag: 'wx', mode: 0o400 });
  const report = initialStockReport({ GITHUB_RUN_ID: '123', GITHUB_RUN_ATTEMPT: '1', GITHUB_SHA: 'a'.repeat(40) });
  const originalStream = fsDefault.createReadStream, originalCloseSync = fsDefault.closeSync;
  let input, inputFd, failure, streamCloseCalls = 0, manualCloseCalls = 0, closeCompleted = false;
  fsDefault.createReadStream = function(name, options) {
    if (input) return originalStream(name, options);
    inputFd = options.fd;
    input = originalStream(name, { ...options, fs: { ...fsDefault, close(fd, callback) {
      assert.equal(fd, inputFd); streamCloseCalls++;
      fs.close(fd, error => { closeCompleted = true; callback(error ?? closeError); });
    } } });
    return input;
  };
  fsDefault.closeSync = function(fd) {
    if (fd === inputFd && !input.closed) manualCloseCalls++;
    return originalCloseSync(fd);
  };
  syncBuiltinESMExports();
  try {
    try {
      await auditStockInputs(report, locations, {
        download: async () => ({ bytes: compressed.length, md5: createHash('md5').update(compressed).digest('hex'), sha256: hash(compressed) }),
        command() { assert.fail('Tiny gzip fixture must not execute a command or fetch native sources'); },
        native() { assert.fail('Tiny gzip fixture must not execute native code'); },
      });
    } catch (error) { failure = error; }
    t.diagnostic(`STOCK_GZIP_CLOSE_REGRESSION ${JSON.stringify({ scope: 'Invented ordinary gzip file; download mocked; no archive, network, compiler, native or device result',
      bytes: compressed.length, compressedBytesRead: input?.bytesRead, sha256: hash(compressed), streamCloseCalls, manualCloseCalls, closeCompleted, error: failure?.message, code: failure?.code,
      inventoryComplete: report.inventory?.complete ?? false, gatesClosed: Object.keys(STOCK_CLOSED_GATES).every(gate => report[gate] === false) })}`);
    assert.ok(input); assert.equal(closeCompleted, true, 'audit must await the actual file close');
    assert.equal(input.closed, true); assert.equal(streamCloseCalls, 1); assert.equal(manualCloseCalls, 0);
    assert.throws(() => fs.fstatSync(inputFd), { code: 'EBADF' }, 'owned descriptor must be closed before return');
    assert.deepEqual(fs.readFileSync(filename), compressed);
    assert.equal(report.archiveDefinedGeometryKnown, false); assert.equal(report.originalArchiveAndMembersUnchanged, false);
    assert.equal(report.nativeReaderBuilt, false); assert.equal(report.nativeReaderExecuted, false);
    for (const [gate, closed] of Object.entries(STOCK_CLOSED_GATES)) assert.equal(report[gate], closed, gate);
    return { report, failure, compressedBytesRead: input.bytesRead };
  } finally {
    fsDefault.createReadStream = originalStream; fsDefault.closeSync = originalCloseSync; syncBuiltinESMExports();
    fs.rmSync(root, { recursive: true, force: true });
  }
}

test('ordinary gzip file completes inventory and closes its descriptor exactly once before settling', async t => {
  const { report, failure } = await ordinaryGzipFixture(t, gzipSync(tar([{ name: 'fixture/images/readme.txt', bytes: Buffer.from('tiny ordinary fixture') }])));
  assert.match(failure.message, /no supported exact monolithic super metadata candidate/);
  assert.equal(report.inventory.complete, true); assert.equal(report.inventory.gzipIntegrityVerified, true);
  assert.equal(report.inventory.tarIntegrityVerified, true); assert.equal(report.inventory.endMarkersVerified, true);
  assert.equal(report.inventory.entries, 1); assert.deepEqual(report.candidates, []);
  assert.match(report.integrityError, /Complete archive byte count/);
});

test('ordinary gzip file parser and trailer failures retain their cause and close the descriptor once', async t => {
  const payload = Buffer.alloc(192 * 1024); let state = 0x12345678;
  for (let i = 0; i < payload.length; i++) { state ^= state << 13; state ^= state >>> 17; state ^= state << 5; payload[i] = state & 255; }
  const unsafe = gzipSync(tar([{ name: '../blocked', bytes: payload }]));
  assert.ok(unsafe.length > 2 * 64 * 1024, 'early parser rejection must leave compressed input unread');
  const good = gzipSync(tar([{ name: 'fixture.txt', bytes: Buffer.from('tiny') }]));
  for (const [compressed, expected] of [[unsafe, /Unsafe|traversal/i], [good.subarray(0, -1), /unexpected end|Truncated/i]]) {
    const { report, failure, compressedBytesRead } = await ordinaryGzipFixture(t, compressed);
    assert.match(failure.message, expected); assert.equal(report.inventory, undefined);
    if (compressed === unsafe) assert.ok(compressedBytesRead < compressed.length, 'early rejection closes before reading the whole compressed file');
  }
});

test('ordinary gzip file close failure rejects completion without claiming verified inventory', async t => {
  const closeError = Object.assign(new Error('injected ordinary gzip close failure'), { code: 'EIO' });
  const { report, failure } = await ordinaryGzipFixture(t, gzipSync(tar([{ name: 'fixture.txt' }])), { closeError });
  assert.equal(failure, closeError); assert.equal(report.inventory, undefined);
  assert.match(report.error, /injected ordinary gzip close failure/);
});

test('member selection fixes exact inventory names and never treats OTA operations scripts or split images as geometry', async () => {
  const inventory = (await scan(tar([{ name: 'unknown-release/images/super.img' }, { name: 'unknown-release/flash_all.sh' },
    { name: 'unknown-release/images/super_1.img' }, { name: 'dynamic_partitions_op_list' }]))).entries;
  const selection = selectCandidates(inventory);
  assert.deepEqual(selection.candidates, [{ name: 'unknown-release/images/super.img', bytes: 0 }]);
  assert.equal(selection.splitCandidates.length, 1); assert.equal(imageMember('a/b/images/super.img'), null);
  assert.equal(selectCandidates(inventory.filter(e => !e.name.endsWith('/super.img'))).candidates.length, 0);
  assert.throws(() => selectCandidates([{ name: 'a/images/super.img', type: '0', bytes: 1 }, { name: 'b/images/super.img', type: '0', bytes: 1 }]), /roots/);
  assert.throws(() => selectCandidates([{ name: 'a/images/super.img', type: '0', bytes: 10 }], { ...STOCK_LIMITS, extractedBytes: 9 }), /ceiling/);
});

test('whole-component binding compares real bytes hashes without substituting version names padding or missing results', () => {
  assert.equal(componentBinding([]).fourComponentByteComparisonsMatched, false);
  const comparisons = Object.entries(OTA_COMPONENTS).map(([name, pin]) => ({ name: `unobserved-fixture/images/${name}`, bytes: pin.bytes, sha256: pin.sha256 }));
  const good = componentBinding(comparisons);
  assert.equal(good.fourComponentByteComparisonsMatched, true); assert.equal(good.selectedRecoveryOtaGeometryLinked, false);
  for (const modify of [a => a.pop(), a => a.push(a[0]), a => { a[0].bytes++; }, a => { a[1].sha256 = 'a'.repeat(64); }]) {
    const a = structuredClone(comparisons); modify(a); assert.equal(componentBinding(a).fourComponentByteComparisonsMatched, false);
  }
});

test('format classification is by actual prefix bytes and compact metadata never invents raw copies', () => {
  const g = geometry(), raw = Buffer.alloc(12288); g.copy(raw, 4096); g.copy(raw, 8192);
  assert.equal(classifyImage(g, g.length), 'compact-liblp'); assert.equal(classifyImage(raw, 2 ** 30), 'raw-super');
  const sparse = Buffer.alloc(28); sparse.writeUInt32LE(0xed26ff3a); assert.equal(classifyImage(sparse, 28), 'android-sparse');
  for (const b of [Buffer.alloc(0), Buffer.from('super.img'), Buffer.alloc(52)]) assert.equal(classifyImage(b, b.length), 'unrecognized');
  assert.throws(() => geometryBounds(Buffer.alloc(4096))); assert.throws(() => geometryBounds(geometry(65536, 0)));
  assert.throws(() => geometryBounds(geometry(2 ** 20 + 512, 1))); assert.throws(() => geometryBounds(geometry(65536, 9)));
  assert.throws(() => geometryBounds(g, false, 12000), /truncated/);
});

test('independent serialized checksum fixtures detect each corrupt metadata/geometry copy without claiming native results', () => {
  const g = geometry(), m = metadata();
  assert.equal(verifySerializedChecksums(g, m).independentSerializedChecksumsVerified, true);
  const copies = [Buffer.from(m), Buffer.from(m)]; copies[0][12] ^= 0x40;
  assert.throws(() => verifySerializedChecksums(g, copies[0]), /header SHA/);
  assert.equal(verifySerializedChecksums(g, copies[1]).serializedSha256, hash(m));
  copies[1][copies[1].length - 1] ^= 0x40; assert.throws(() => verifySerializedChecksums(g, copies[1]), /tables SHA/);
  const bad = Buffer.from(g); bad[8] ^= 0x40; assert.throws(() => verifySerializedChecksums(bad, m), /geometry SHA/);
  assert.throws(() => verifySerializedChecksums(g, m.subarray(0, -1)), /Truncated/);
  const badStride = Buffer.from(m); badStride.writeUInt32LE(1, 124); assert.throws(() => metadataBounds(badStride, 65536), /stride/);
  const badRange = Buffer.from(m); badRange.writeUInt32LE(0xffffffff, 120); assert.throws(() => metadataBounds(badRange, 65536));
});

test('sparse preflight rejects expansion bombs unsafe chunk lengths invalid indices overlaps and unsupported versions', () => {
  const h = Buffer.alloc(28); h.writeUInt32LE(0xed26ff3a); h.writeUInt16LE(1, 4); h.writeUInt16LE(28, 8); h.writeUInt16LE(12, 10);
  h.writeUInt32LE(4096, 12); h.writeUInt32LE(2, 16); h.writeUInt32LE(1, 20);
  const info = sparseHeader(h, 8232); assert.equal(info.expandedBytes, 8192);
  const c = Buffer.alloc(12); c.writeUInt16LE(0xcac1); c.writeUInt32LE(2, 4); c.writeUInt32LE(8204, 8);
  assert.equal(sparseChunk(c, info, 28, 0, 8232).covered, 2);
  for (const modify of [b => b.writeUInt16LE(2, 4), b => b.writeUInt32LE(0xffffffff, 16), b => b.writeUInt32LE(0xffffffff, 20), b => b.writeUInt32LE(0, 12)]) {
    const bad = Buffer.from(h); modify(bad); assert.throws(() => sparseHeader(bad, 8232));
  }
  for (const modify of [b => b.writeUInt16LE(0xdead), b => b.writeUInt32LE(3, 4), b => b.writeUInt32LE(12, 8), b => b.writeUInt16LE(1, 2)]) {
    const bad = Buffer.from(c); modify(bad); assert.throws(() => sparseChunk(bad, info, 28, 0, 8232));
  }
  assert.throws(() => sparseChunk(c, info, 28, 1, 8232)); assert.throws(() => sparseChunk(c, info, 28, 0, 8231));
});

test('topology checks exact uint64 units indices physical bounds ownership group limits and per-slot overlap', () => {
  const good = validateTopology(topology()); assert.equal(good.partitions[0].bytes, '4096');
  for (const modify of [
    m => { m.partitions[0].groupIndex = 1; }, m => { m.partitions[0].firstExtentIndex = 1; },
    m => { m.partitions[0].numExtents = 0xffffffff; }, m => { m.extents[0].targetSource = 1; },
    m => { m.extents[0].targetType = 2; }, m => { m.extents[0].targetData = '0'; },
    m => { m.extents[0].numSectors = '18446744073709551615'; }, m => { m.extents[0].numSectors = '18446744073709551616'; },
    m => { m.extents[0].targetData = '16384'; }, m => { m.extents[0].numSectors = '7'; },
    m => { m.extents[0].targetData = '2049'; }, m => { m.blockDevices[0].firstLogicalSector = '1'; },
    m => { m.blockDevices[0].alignmentOffsetBytes = 1048576; }, m => { m.groups[0].maximumBytes = '512'; },
    m => { m.partitions.push({ ...m.partitions[0], name: 'product' }); },
    m => { m.extents.push({ ...m.extents[0] }); }, m => { m.blockDevices[0].sizeBytes = 8388608; },
    m => { m.partitions[0].name = '../system'; }, m => { m.groups.push({ ...m.groups[0] }); },
  ]) { const m = topology(); modify(m); assert.throws(() => validateTopology(m)); }
  const overlap = topology(); overlap.partitions[0].numExtents = 2; overlap.extents.push({ ...overlap.extents[0] });
  assert.throws(() => validateTopology(overlap), /Overlapping/);
  const zero = topology(); zero.extents[0] = { numSectors: '8', targetType: 1, targetData: '0', targetSource: 0 }; validateTopology(zero);
  zero.extents[0].targetSource = 1; assert.throws(() => validateTopology(zero), /zero target/);
});

// Invented ordinary-file bytes exercise the validation boundary, not AOSP or
// stock acceptance. The runner must still import each genuine native Copy.
function reallocationFixture(raw = false) {
  const original = topology(); original.blockDevices[0].sizeBytes = '9126805504';
  const candidate = structuredClone(original);
  const sizes = [['system', 4464414720], ['vendor', 1610612736], ['product', 1225023488], ['odm', 1179648], ['system_ext', 187146240]];
  candidate.groups.push({ name: 'qti_dynamic_partitions', maximumBytes: '9122611200', flags: 0 });
  candidate.partitions = []; candidate.extents = [];
  let cursor = 2048n;
  for (const [name, bytes] of sizes) {
    candidate.partitions.push({ name, groupIndex: 1, attributes: 1, firstExtentIndex: candidate.extents.length, numExtents: 1 });
    candidate.extents.push({ numSectors: String(bytes / 512), targetType: 0, targetData: String(cursor), targetSource: 0 });
    cursor = (cursor + BigInt(bytes / 512) + 2047n) / 2048n * 2048n;
  }
  const arrays = [[candidate.partitions, 52], [candidate.extents, 24], [candidate.groups, 48], [candidate.blockDevices, 64]];
  const h = Buffer.alloc(128), tables = Buffer.alloc(arrays.reduce((n, [a, stride]) => n + a.length * stride, 0));
  h.writeUInt32LE(0x414c5030); h.writeUInt16LE(10, 4); h.writeUInt32LE(128, 8); h.writeUInt32LE(tables.length, 44);
  let start = 0;
  for (const [i, [a, stride]] of arrays.entries()) { h.writeUInt32LE(start, 80 + i * 12); h.writeUInt32LE(a.length, 84 + i * 12); h.writeUInt32LE(stride, 88 + i * 12); start += a.length * stride; }
  let at = 0;
  for (const p of candidate.partitions) { tables.write(p.name, at); tables.writeUInt32LE(p.attributes, at + 36); tables.writeUInt32LE(p.firstExtentIndex, at + 40); tables.writeUInt32LE(p.numExtents, at + 44); tables.writeUInt32LE(p.groupIndex, at + 48); at += 52; }
  for (const e of candidate.extents) { tables.writeBigUInt64LE(BigInt(e.numSectors), at); tables.writeUInt32LE(e.targetType, at + 8); tables.writeBigUInt64LE(BigInt(e.targetData), at + 12); tables.writeUInt32LE(e.targetSource, at + 20); at += 24; }
  for (const g of candidate.groups) { tables.write(g.name, at); tables.writeUInt32LE(g.flags, at + 36); tables.writeBigUInt64LE(BigInt(g.maximumBytes), at + 40); at += 48; }
  for (const d of candidate.blockDevices) { tables.writeBigUInt64LE(BigInt(d.firstLogicalSector), at); tables.writeUInt32LE(d.alignmentBytes, at + 8); tables.writeUInt32LE(d.alignmentOffsetBytes, at + 12); tables.writeBigUInt64LE(BigInt(d.sizeBytes), at + 16); tables.write(d.name, at + 24); tables.writeUInt32LE(d.flags, at + 60); at += 64; }
  Buffer.from(hash(tables), 'hex').copy(h, 48); Buffer.from(hash(h), 'hex').copy(h, 12);
  candidate.header = { headerBytes: h.length, tablesBytes: tables.length };
  const blob = Buffer.concat([h, tables]), bytes = Buffer.concat([geometry(), blob]);
  const memoryControls = { corruptHeaderChecksumRejected: true, corruptTablesChecksumRejected: true, truncatedMetadataRejected: true, corruptGeometryChecksumRejected: true };
  const geometryCopies = raw ? ['primary', 'backup'] : ['compact'];
  const decoded = { schema: 1, readerRevision: STOCK_PINS.core.revision, defaultPartitionOpenerUsed: false, inputDescriptorsReadOnly: true,
    format: raw ? 'raw-super' : 'compact-liblp', serializedMetadataRead: true, memoryControls,
    geometryCopies: geometryCopies.map((copy, i) => ({ copy, offsetBytes: raw ? 4096 + i * 4096 : 0, liblpAccepted: true, auditBoundsSupported: true, geometry: original.geometry })),
    geometryViews: geometryCopies.map(copy => ({ copy, geometry: original.geometry, metadataEndBytes: 274432,
      copies: (raw ? [0, 1] : [null]).flatMap(slot => (raw ? ['primary', 'backup'] : ['compact']).map(copy => ({ copy, slot,
        offsetBytes: raw ? 12288 + 65536 * slot + (copy === 'backup' ? 131072 : 0) : 4096,
        safetyPreflightPassed: true, liblpCalled: true, liblpAccepted: true, metadata: structuredClone(original), serializedSha256: hash(metadata()) }))) })) };
  const result = { schema: 1, readerRevision: STOCK_PINS.core.revision, defaultPartitionOpenerUsed: false, inputDescriptorsReadOnly: true,
    kind: 'ordinary-file-candidate-reallocation', importedWithNullOpener: true, partitionTableWriterUsed: false, logicalImagePayloadsRead: false,
    replays: decoded.geometryViews.flatMap(view => view.copies.map(copy => ({ geometryCopy: view.copy, copy: copy.copy, slot: copy.slot,
      originalSerializedSha256: copy.serializedSha256, importedGeometryAndBackingPreserved: true, geometryAndBackingPreserved: true, readbackVerified: true,
      metadata: structuredClone(candidate), output: { filename: `reallocated-0-${view.copy}-${copy.copy}-${copy.slot ?? 0}.img`, bytes: bytes.length,
        sha256: hash(bytes), serializedSha256: hash(blob) }, memoryControls: { ...memoryControls },
      capacityControls: { groupCapacityOverflowRejected: true, physicalCapacityOverflowRejected: true } }))) };
  return { decoded, result, bytes };
}

test('candidate reallocation requires every accepted authentic identity and preserves geometry/backing records', () => {
  for (const raw of [false, true]) {
    const fixture = reallocationFixture(raw);
    assert.equal(stockAudit.validateReallocationReport(fixture.result, fixture.decoded), fixture.result);
    assert.equal(fixture.result.replays.length, raw ? 8 : 1);
    for (const edit of [r => r.replays.pop(), r => r.replays.push(r.replays[0]), r => { r.replays[0].originalSerializedSha256 = '0'.repeat(64); },
      r => { r.replays[0].slot = 7; }, r => { r.importedWithNullOpener = false; }, r => { r.defaultPartitionOpenerUsed = true; },
      r => { r.partitionTableWriterUsed = true; }, r => { r.logicalImagePayloadsRead = true; },
      r => { r.replays[0].metadata.geometry.metadataSlots = 3; }, r => { r.replays[0].metadata.blockDevices[0].alignmentBytes = 4096; },
      r => { r.replays[0].metadata.blockDevices[0].sizeBytes = '9126806016'; }, r => { r.replays[0].metadata.blockDevices[0].firstLogicalSector = '4096'; },
      r => { r.replays[0].importedGeometryAndBackingPreserved = false; }, r => { r.replays[0].geometryAndBackingPreserved = false; },
      r => { r.replays[0].readbackVerified = false; }, r => { r.replays[0].output.filename = '../unowned.img'; },
      r => { r.replays[0].memoryControls.corruptTablesChecksumRejected = false; }, r => { delete r.replays[0].capacityControls.physicalCapacityOverflowRejected; }]) {
      const r = structuredClone(fixture.result); edit(r); assert.throws(() => stockAudit.validateReallocationReport(r, fixture.decoded));
    }
  }
});

test('candidate reallocation rejects stale sizes overlap overflow zero targets and changed group or readonly policy', () => {
  const fixture = reallocationFixture();
  assert.equal(stockAudit.STOCK_REALLOCATION.totalPartitionBytes, '7488376832');
  assert.deepEqual(stockAudit.STOCK_REALLOCATION.partitions.map(p => p.bytes), ['4464414720', '1610612736', '1225023488', '1179648', '187146240']);
  assert.equal(stockAudit.STOCK_LIMITS.reallocationCopies, 32); assert.equal(stockAudit.STOCK_LIMITS.reallocationBytes, 16 * 1024 ** 2);
  for (const edit of [m => { m.extents[0].numSectors = String(2658725888 / 512); },
    m => { m.extents[1].targetData = m.extents[0].targetData; }, m => { m.extents[0].numSectors = '18446744073709551615'; },
    m => { m.extents[0].targetType = 1; m.extents[0].targetData = '0'; }, m => { m.partitions[0].attributes = 0; },
    m => { m.partitions[0].name = 'system_a'; }, m => { m.partitions.pop(); m.extents.pop(); },
    m => { m.groups[1].maximumBytes = '9126805504'; }, m => { m.groups[1].flags = 1; }, m => { m.partitions[0].groupIndex = 0; }]) {
    const r = structuredClone(fixture.result); edit(r.replays[0].metadata); assert.throws(() => stockAudit.validateReallocationReport(r, fixture.decoded));
  }
  const plan = JSON.parse(fs.readFileSync(path.join(project, 'compat/recovery-install-contract/candidate-plan.json')));
  for (const p of stockAudit.STOCK_REALLOCATION.partitions) assert.equal(String(plan.images.find(i => i.name === p.name).bytes), p.bytes);
});

test('candidate output validation checks actual compact bytes checksums exact length and native digests', () => {
  const { result, bytes } = reallocationFixture(), replay = result.replays[0];
  const checked = stockAudit.validateReallocationOutput(bytes, replay);
  assert.equal(checked.independentSerializedChecksumsVerified, true);
  for (const at of [8, 4096 + 12, bytes.length - 1]) {
    const bad = Buffer.from(bytes); bad[at] ^= 0x40;
    const row = structuredClone(replay); row.output.sha256 = hash(bad);
    assert.throws(() => stockAudit.validateReallocationOutput(bad, row));
  }
  for (const bad of [bytes.subarray(0, -1), Buffer.concat([bytes, Buffer.from([0])])]) {
    const row = structuredClone(replay); row.output.bytes = bad.length; row.output.sha256 = hash(bad);
    assert.throws(() => stockAudit.validateReallocationOutput(bad, row));
  }
  for (const edit of [r => { r.output.bytes++; }, r => { r.output.sha256 = '0'.repeat(64); }, r => { r.output.serializedSha256 = '0'.repeat(64); },
    r => { r.metadata.geometry.metadataSlots = 3; }]) {
    const row = structuredClone(replay); edit(row); assert.throws(() => stockAudit.validateReallocationOutput(bytes, row));
  }
});

test('native reallocation uses retained authentic Copy metadata nullptr import exclusive serializer and per-copy controls', () => {
  const cpp = fs.readFileSync(path.join(project, 'compat/stock-liblp-geometry-audit/harness.cpp'), 'utf8');
  assert.match(cpp, /MetadataBuilder::New\(original, nullptr\)/);
  for (const api of ['RemoveGroupAndPartitions', 'AddGroup', 'AddPartition', 'ResizePartition', 'WriteToImageFile', 'ReadFromImageFile']) assert.ok(cpp.includes(api), api);
  for (const field of ['importedGeometryAndBackingPreserved', 'geometryAndBackingPreserved', 'groupCapacityOverflowRejected', 'physicalCapacityOverflowRejected']) assert.ok(cpp.includes(field), field);
  assert.doesNotMatch(cpp, /lp::PartitionOpener|UpdatePartitionTable|FlashPartitionTable|BlockDeviceInfo\s*\(/);
  assert.match(cpp, /mode == "reallocate"/);
});

test('production replay boundary checks every actual output byte and records native versus independent controls separately', async () => {
  const { decoded, result, bytes } = reallocationFixture(true), opened = [], closed = [], writes = [];
  for (const metadata of [...decoded.geometryViews.flatMap(view => view.copies.map(copy => copy.metadata)),
    ...result.replays.map(replay => replay.metadata)]) {
    for (const rows of [metadata.partitions, metadata.groups, metadata.blockDevices]) {
      for (const row of rows) row.nameHex = Buffer.concat([Buffer.from(row.name, 'ascii'), Buffer.alloc(36 - row.name.length)]).toString('hex');
    }
  }
  const originalResult = structuredClone(result);
  const root = '/invented-exclusive-root', evidence = `${root}/evidence`;
  const operations = { native(binary, args) {
    assert.deepEqual(args, ['reallocate', `${root}/inputs/source.img`, `${root}/inputs/reallocated-0`]);
    return structuredClone(result);
  }, readOnly(filename) { opened.push(filename); return filename; }, ordinary: () => ({ size: bytes.length }),
  at: () => bytes, io: { closeSync: fd => closed.push(fd) }, write: (...args) => writes.push(args) };
  const summary = await stockAudit.replayStockReallocation('/invented-binary', `${root}/inputs/source.img`, decoded, root, evidence, 0, operations);
  assert.equal(summary.ordinaryFileReallocationValidated, true); assert.equal(summary.acceptedCopyCount, 8);
  assert.equal(summary.ordinaryFileBytes, bytes.length * 8); assert.equal(opened.length, 8); assert.deepEqual(closed, opened);
  assert.equal(writes.length, 1); assert.equal(summary.evidence.sha256, hash(writes[0][1]));
  const detail = JSON.parse(writes[0][1]);
  assert.equal(detail.replays[0].auditControls.overlapRejectedByIndependentAudit, true);
  assert.equal(detail.replays[0].auditControls.uint64OverflowRejectedByIndependentAudit, true);
  assert.equal(detail.replays[0].capacityControls.physicalCapacityOverflowRejected, true);
  assert.equal(detail.replays[0].outputIndependentlyVerified, true);
  assert.deepEqual(result, originalResult, 'audit controls must not mutate the native replay metadata or fixed-name evidence');
  const wrongNamePadding = structuredClone(result); wrongNamePadding.replays[0].metadata.partitions[0].nameHex = '00'.repeat(36);
  await assert.rejects(stockAudit.replayStockReallocation('/invented-binary', `${root}/inputs/source.img`, decoded, root, evidence, 0,
    { ...operations, native: () => wrongNamePadding }), /fixed-array table name padding/);
  assert.equal(writes.length, 1, 'invalid native name bytes must not acquire confirmed replay evidence');
  const bad = Buffer.from(bytes); bad[bad.length - 1] ^= 0x40;
  await assert.rejects(stockAudit.replayStockReallocation('/invented-binary', `${root}/inputs/source.img`, decoded, root, evidence, 0,
    { ...operations, at: () => bad }), /SHA-256/);
  assert.equal(writes.length, 1, 'a failed output must not acquire confirmed replay evidence');
  const st = STOCK_LIMITS.metadataMaxBytes;
  await assert.rejects(stockAudit.replayStockReallocation('/invented-binary', `${root}/inputs/source.img`, decoded, root, evidence, 0,
    { ...operations, ordinary: () => ({ size: 4096 + st + 1 }) }), /output.*length|size/i);
  const wrongName = structuredClone(result); wrongName.replays[0].output.filename = 'reallocated-1-primary-primary-0.img';
  await assert.rejects(stockAudit.replayStockReallocation('/invented-binary', `${root}/inputs/source.img`, decoded, root, evidence, 0,
    { ...operations, native: () => wrongName }), /filename.*identity/);
});

test('native harness pins read APIs denies default opener preserves raw flags and actually defines negative controls', () => {
  const cpp = fs.readFileSync(path.join(project, 'compat/stock-liblp-geometry-audit/harness.cpp'), 'utf8');
  for (const api of ['ReadFromImageFile(fd)', 'ReadPrimaryGeometry', 'ReadBackupGeometry', 'ReadPrimaryMetadata', 'ReadBackupMetadata',
    'ReadMetadata(opener, "archive-super", slot)', 'ParseGeometry', 'ParseMetadata', 'F_DUPFD_CLOEXEC', 'sparse_file_import(input, true, true)']) assert.ok(cpp.includes(api), api);
  assert.doesNotMatch(cpp, /lp::PartitionOpener|FlashPartitionTable|UpdatePartitionTable|\/dev\/block/);
  assert.match(cpp, /name == "archive-super" && flags == O_RDONLY/); assert.match(cpp, /slot >= 2/);
  for (const control of ['corruptHeaderChecksumRejected', 'corruptTablesChecksumRejected', 'truncatedMetadataRejected', 'corruptGeometryChecksumRejected']) assert.ok(cpp.includes(control));
  assert.match(cpp, /sizeof\(LpMetadataBlockDevice\)/); assert.match(cpp, /d.entry_size != stride/);
  assert.match(cpp, /#include "images.h"/); assert.doesNotMatch(cpp, /lp::LpMetadataGeometry/);
  const cmake = fs.readFileSync(path.join(project, 'compat/stock-liblp-geometry-audit/CMakeLists.txt'), 'utf8');
  assert.ok(cmake.includes('android-sources.cmake')); assert.doesNotMatch(cmake, /OpenSSL::|find_package\(OpenSSL/);
});

test('host compiler corrections are anchored and limited to the unchanged affected source/language', () => {
  assert.equal(STOCK_PINS.boringssl.anchors['src/crypto/x509/t_x509.c'], '4bf058acf71d35da8b6b2ba5b1d82b7543233293ad465ebfd7d6346870d5cfb5');
  const cmake = fs.readFileSync(path.join(project, 'compat/stock-liblp-geometry-audit/CMakeLists.txt'), 'utf8');
  assert.match(cmake, /target_compile_options\(stock_aosp_crypto PRIVATE[^)]*-Werror/);
  assert.match(cmake, /if\(CMAKE_C_COMPILER_ID STREQUAL "Clang" AND CMAKE_C_COMPILER_VERSION VERSION_GREATER_EQUAL 13\)\s+set_property\(SOURCE "\$\{boringssl\}\/src\/crypto\/x509\/t_x509\.c" APPEND PROPERTY\s+COMPILE_OPTIONS "\$<\$<COMPILE_LANGUAGE:C>:-Wno-error=unused-but-set-variable>"\)\s+endif\(\)/);
  assert.equal((cmake.match(/-Wno-error=unused-but-set-variable/g) ?? []).length, 1);
  assert.doesNotMatch(cmake, /-Wno-unused-but-set-variable/);
  assert.match(cmake, /set_property\(SOURCE "\$\{core\}\/fs_mgr\/liblp\/utility\.cpp" APPEND PROPERTY\s+COMPILE_OPTIONS "\$<\$<COMPILE_LANGUAGE:CXX>:-include>" "\$<\$<COMPILE_LANGUAGE:CXX>:algorithm>"\)/);
  assert.equal((cmake.match(/COMPILE_LANGUAGE:CXX>:-include/g) ?? []).length, 1);
});

// Run production orchestration/finalization unchanged, replacing only external
// I/O and the native boundary with bounded invented in-memory responses. These
// fixture success fields establish no actual archive or native result.
function orchestrationFixture({ extra, mode = () => 'ok', removalFails = false, diagnosticFails = false, closeFails = false, inspectFails = false, downloadFails = false, reallocateFails = false } = {}) {
  const root = '/in-memory-stock-audit', locations = { root, inputs: `${root}/inputs`, evidence: `${root}/evidence`, reports: `${root}/reports` };
  const report = initialStockReport({ GITHUB_RUN_ID: '123', GITHUB_RUN_ATTEMPT: '1', GITHUB_SHA: 'a'.repeat(40) });
  const compact = Buffer.concat([geometry(), metadata()]);
  const members = [{ name: 'fixture-release/images/super.img', type: '0', bytes: compact.length, payload: compact }];
  if (extra) members.push({ name: `fixture-release/images/${extra}`, type: '0', bytes: 4096, payload: Buffer.alloc(4096) });
  const entries = members.map(({ payload, ...row }) => row), inventoryText = entries.map(row => `${JSON.stringify(row)}\n`).join('');
  const files = new Map(), handles = new Map(), outputs = new Map(), diagnostics = [], nativeCalls = [], attempts = { summary: 0, report: 0 };
  let nextFd = 1, closeFailed = false;
  const decoded = { schema: 1, readerRevision: STOCK_PINS.core.revision, defaultPartitionOpenerUsed: false, inputDescriptorsReadOnly: true,
    format: 'compact-liblp', geometryCopiesAgree: null,
    geometryCopies: [{ copy: 'compact', offsetBytes: 0, liblpAccepted: true, auditBoundsSupported: true, geometry: topology().geometry }],
    geometryViews: [{ copy: 'compact', geometry: topology().geometry, metadataEndBytes: 274432, copies: [{ copy: 'compact', slot: null, offsetBytes: 4096,
      safetyPreflightPassed: true, liblpCalled: true, liblpAccepted: true, serializedSha256: hash(metadata()),
      metadata: { ...topology(), header: { headerBytes: 128, tablesBytes: metadata().length - 128 } } }] }],
    serializedMetadataRead: true, compactImageLengthMatchesSerialized: true, memoryControls: { corruptHeaderChecksumRejected: true,
      corruptTablesChecksumRejected: true, truncatedMetadataRejected: true, corruptGeometryChecksumRejected: true } };
  const reportPath = `${locations.reports}/stock-liblp-geometry-audit.json`, summaryPath = `${locations.reports}/summary.md`;
  const operations = {
    io: { mkdirSync() {}, fsyncSync() {}, fchmodSync() {}, closeSync(fd) {
      if (closeFails && typeof fd === 'string' && !closeFailed) { closeFailed = true; throw new Error('injected input-close cleanup failure'); }
    } },
    download: async (filename, reviewedSha, { summary }) => {
      if (downloadFails) return transferArchiveRanges({ url: 'https://fixture.invalid/stock.tgz', bytes: 8, md5: '0'.repeat(32) }, '',
        () => assert.fail('failed metadata request must not write archive bytes'), { summary, records: [],
          request: async () => new Response(null, { status: 503 }), policy: { ...STOCK_TRANSFER, attemptsPerRange: 1 } });
      return { bytes: STOCK_SOURCE.bytes, md5: STOCK_SOURCE.md5, sha256: 'b'.repeat(64) };
    },
    gzipPass: async (filename, callbacks) => {
      for (const row of entries) {
        const state = await callbacks.begin?.(row);
        await callbacks.data?.(row, members.find(m => m.name === row.name).payload, state); await callbacks.end?.(row, state);
      }
      return { entries, sha256: hash(inventoryText), tarBytes: 8192, gzipIntegrityVerified: true, tarIntegrityVerified: true, endMarkersVerified: true };
    },
    diskSpace() {}, write(filename, bytes) { outputs.set(filename, String(bytes)); },
    exclusive(filename) { const fd = nextFd++; handles.set(fd, filename); files.set(filename, Buffer.alloc(0)); return fd; },
    ordinary(fd) { return { size: files.get(handles.get(fd)).length }; },
    put(fd, bytes) { const filename = handles.get(fd); files.set(filename, Buffer.concat([files.get(filename), bytes])); },
    readOnly: filename => filename, at: (filename, offset, length) => files.get(filename).subarray(offset, offset + length),
    command() { return ''; }, checkSources: () => ({ pinnedFixtureSources: true }), compiledSources: () => [], evidenceSize: () => 0,
    hashFile: async filename => files.has(filename) ? { bytes: files.get(filename).length, sha256: hash(files.get(filename)) }
      : { bytes: filename.endsWith('.tgz') ? STOCK_SOURCE.bytes : 1, md5: STOCK_SOURCE.md5, sha256: 'b'.repeat(64) },
    native(binary, args) {
      assert.equal(args[0], 'inspect'); nativeCalls.push(args[1]);
      if (inspectFails) throw new Error('injected native inspection failure');
      return structuredClone(decoded);
    },
    // Invent only this external native/ordinary-output boundary. The real
    // validator and production boundary have separate byte-mutation controls.
    reallocate() {
      if (reallocateFails) throw new Error('injected genuine-metadata reallocation failure');
      return { ordinaryFileReallocationValidated: true, acceptedCopyCount: 1, ordinaryFileBytes: 8192, scope: 'Invented test boundary only' };
    },
    outputOptions: {
      writeOutput(filename, contents, maximum) {
        assert.ok(Buffer.byteLength(contents) <= maximum);
        const output = filename === summaryPath ? 'summary' : 'report', attempt = ++attempts[output], action = mode(output, attempt);
        if (action !== 'before') outputs.set(filename, action === 'partial' ? contents.slice(0, 150) : contents);
        if (action !== 'ok') throw new Error(`injected ${output} ${action} write failure`);
      },
      removeOutput(filename) { if (removalFails) throw new Error('injected removal denied '.repeat(1000)); outputs.delete(filename); },
      diagnostic(message) { diagnostics.push(message); if (diagnosticFails) throw new Error('injected diagnostic cleanup failure'); },
    },
  };
  return { report, reportPath, summaryPath, outputs, diagnostics, nativeCalls, attempts,
    run: () => auditStockInputs(report, locations, operations) };
}

function assertBlocked(fixture) {
  assert.equal(fixture.report.archiveDefinedGeometryKnown, false);
  assert.equal(fixture.report.ordinaryFileReallocationValidated, false);
  for (const [gate, closed] of Object.entries(STOCK_CLOSED_GATES)) assert.equal(fixture.report[gate], closed, gate);
  if (fixture.outputs.has(fixture.reportPath)) {
    const persisted = JSON.parse(fixture.outputs.get(fixture.reportPath));
    assert.equal(persisted.archiveDefinedGeometryKnown, false); assert.match(persisted.status, /^blocked-/);
    assert.equal(persisted.ordinaryFileReallocationValidated, false);
    assert.deepEqual(persisted.candidates, fixture.report.candidates);
  }
  if (fixture.outputs.has(fixture.summaryPath)) {
    assert.match(fixture.outputs.get(fixture.summaryPath), /Archive-defined geometry known: false/);
    assert.doesNotMatch(fixture.outputs.get(fixture.summaryPath), /Archive-defined geometry known: true/);
  }
}

test('production orchestration retains one complete mocked compact result without real archive or native access', async () => {
  const fixture = orchestrationFixture(); await fixture.run();
  assert.equal(fixture.report.archiveDefinedGeometryKnown, true); assert.equal(fixture.report.candidates[0].archiveEvidenceValid, true);
  assert.equal(fixture.report.candidateCoverage[0].status, 'native-evidence-valid');
  assert.equal(fixture.report.ordinaryFileReallocationValidated, true);
  assert.equal(fixture.report.candidates[0].reallocation.acceptedCopyCount, 1);
  assert.equal(fixture.nativeCalls.length, 1); assert.deepEqual(fixture.attempts, { summary: 1, report: 1 });
  for (const [gate, closed] of Object.entries(STOCK_CLOSED_GATES)) assert.equal(fixture.report[gate], closed, gate);
});

test('production replay failure preserves original accepted-copy evidence but closes offline and readiness claims', async () => {
  const fixture = orchestrationFixture({ reallocateFails: true });
  await assert.rejects(fixture.run(), /injected genuine-metadata reallocation failure/); assertBlocked(fixture);
  assert.equal(fixture.report.ordinaryFileReallocationValidated, false);
  assert.equal(fixture.report.candidates[0].archiveEvidenceValid, true);
  assert.equal(fixture.report.candidates[0].metadataCopies.length, 1);
  assert.match(fixture.report.blockedAtStage, /candidate-reallocation/);
});

for (const extra of ['super_empty.img', 'super_1.img']) test(`production orchestration keeps aggregate geometry blocked with unresolved ${extra}`, async () => {
  const fixture = orchestrationFixture({ extra });
  await assert.rejects(fixture.run(), /Stock geometry evidence remains blocked/); assertBlocked(fixture);
  assert.equal(fixture.report.candidates[0].archiveEvidenceValid, true); assert.equal(fixture.nativeCalls.length, 1);
  if (extra === 'super_empty.img') {
    assert.equal(fixture.report.selection.candidates.length, 2);
    const unsupported = fixture.report.candidateCoverage.find(c => c.member.endsWith(extra));
    assert.equal(unsupported.nativeReaderCalled, false); assert.equal(unsupported.status, 'unsupported-signature');
    assert.match(unsupported.reason, /metadata absence is not established/);
  } else {
    assert.equal(fixture.report.selection.splitCandidateCount, 1);
    assert.equal(fixture.report.selection.splitCandidates[0].name, `fixture-release/images/${extra}`);
    assert.ok(fixture.report.aggregateGeometryBlockers.some(reason => /split\/alternate.*unresolved/.test(reason)));
  }
});

test('production output recovery rewrites both outputs as blocked after partial or write-then-throw failure', async () => {
  for (const output of ['summary', 'report']) for (const boundary of ['partial', 'after']) {
    const fixture = orchestrationFixture({ mode: (name, attempt) => name === output && attempt === 1 ? boundary : 'ok' });
    await assert.rejects(fixture.run(), new RegExp(`Final ${output} write failed`)); assertBlocked(fixture);
    assert.equal(fixture.report.candidates[0].archiveEvidenceValid, true); assert.deepEqual(fixture.attempts, { summary: 2, report: 2 });
    assert.deepEqual(fixture.report.finalOutputFailures, [{ output, attempt: 1, message: `injected ${output} ${boundary} write failure` }]);
    assert.equal(fixture.diagnostics.length, 0);
  }
});

test('production retry exhaustion removes unconfirmed outputs or reports failed cleanup without bypassing the other report', async () => {
  for (const output of ['summary', 'report']) for (const removalFails of [false, true]) {
    const fixture = orchestrationFixture({ removalFails, diagnosticFails: removalFails && output === 'summary',
      mode: (name, attempt) => name === output ? attempt === 1 ? 'after' : 'before' : 'ok' });
    await assert.rejects(fixture.run(), new RegExp(`Final ${output} write failed`));
    assert.equal(fixture.report.archiveDefinedGeometryKnown, false); assert.deepEqual(fixture.attempts, { summary: 2, report: 2 });
    assert.equal(fixture.outputs.has(output === 'summary' ? fixture.summaryPath : fixture.reportPath), removalFails);
    assert.equal(fixture.diagnostics.length, 1); assert.ok(fixture.diagnostics[0].length <= 600);
    assert.match(fixture.diagnostics[0], removalFails ? /partial or stale file may remain because removal failed/ : /partial or stale file was removed/);
    assert.ok(fixture.report.finalOutputFailures.every(f => f.message.length <= 300));
    if (output === 'summary') {
      const persisted = JSON.parse(fixture.outputs.get(fixture.reportPath)); assert.equal(persisted.archiveDefinedGeometryKnown, false);
      if (removalFails) assert.deepEqual(persisted.finalOutputFailures.slice(-2).map(f => f.output), ['summary removal', 'summary diagnostic']);
    } else assert.match(fixture.outputs.get(fixture.summaryPath), /Archive-defined geometry known: false/);
  }
});

test('production input-close cleanup failure still reaches blocked JSON and summary', async () => {
  const fixture = orchestrationFixture({ closeFails: true });
  await assert.rejects(fixture.run(), /injected input-close cleanup failure/); assertBlocked(fixture);
  assert.equal(fixture.report.extractedMembers.length, 1); assert.equal(fixture.nativeCalls.length, 0);
});

test('production coverage records a failed native inspection call without claiming validated metadata', async () => {
  const fixture = orchestrationFixture({ inspectFails: true });
  await assert.rejects(fixture.run(), /injected native inspection failure/); assertBlocked(fixture);
  const coverage = fixture.report.candidateCoverage[0];
  assert.equal(coverage.nativeReaderCalled, true); assert.equal(coverage.status, 'native-result-blocked');
  assert.equal(coverage.reason, 'injected native inspection failure'); assert.equal(fixture.report.candidates.length, 0);
});

test('production download failure persists transfer evidence and unperformed integrity without inferring mutation', async () => {
  const fixture = orchestrationFixture({ downloadFails: true });
  await assert.rejects(fixture.run(), /HTTP 503/); assertBlocked(fixture);
  const persisted = JSON.parse(fixture.outputs.get(fixture.reportPath));
  assert.equal(persisted.blockedAtStage, 'archive-download'); assert.equal(persisted.archiveAuthenticated, false);
  assert.equal(persisted.archiveTransfer.status, 'failed'); assert.equal(persisted.archiveTransfer.requests, 1);
  assert.equal(persisted.archiveTransfer.lastRequest.status, 503); assert.equal(persisted.archiveTransfer.committedBytes, 0);
  assert.equal(persisted.archiveTransfer.observedCompleteIdentity, null);
  assert.equal(persisted.integrityEvidence.archiveAndMembers.status, 'not-performed');
  assert.equal(persisted.integrityEvidence.nativeSources.status, 'not-performed');
  assert.equal(persisted.originalArchiveAndMembersUnchanged, false); assert.equal(persisted.sourceFilesUnchanged, false);
  assert.deepEqual(persisted.extractedMembers, []); assert.equal(fixture.nativeCalls.length, 0);
  assert.match(fixture.outputs.get(fixture.summaryPath), /do not establish mutation/);
});

test('default bounded output writer replaces stale ordinary text after existing failure', () => {
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'stock-final-output-'));
  try {
    const fixture = orchestrationFixture(), reportPath = path.join(work, 'report.json'), summaryPath = path.join(work, 'summary.md');
    fixture.report.archiveDefinedGeometryKnown = true; fixture.report.status = 'archive-defined-geometry-read-selected-ota-and-hardware-unvalidated';
    fs.writeFileSync(reportPath, '{"archiveDefinedGeometryKnown":true}'); fs.writeFileSync(summaryPath, 'Archive-defined geometry known: true');
    const failure = new Error('existing final integrity failure');
    assert.equal(writeFinalStockOutputs(fixture.report, failure, { reportPath, summaryPath }), failure);
    assert.equal(JSON.parse(fs.readFileSync(reportPath)).archiveDefinedGeometryKnown, false);
    assert.match(fs.readFileSync(summaryPath, 'utf8'), /Archive-defined geometry known: false/);
  } finally { fs.rmSync(work, { recursive: true, force: true }); }
});

test('native decoded contract cannot omit copy/slot results hide invalid statuses or fabricate complete memory controls', () => {
  const g = { metadataMaxBytes: 65536, metadataSlots: 2, logicalBlockBytes: 4096 };
  const fixture = { schema: 1, readerRevision: STOCK_PINS.core.revision, defaultPartitionOpenerUsed: false, inputDescriptorsReadOnly: true,
    format: 'raw-super', geometryCopies: ['primary', 'backup'].map((copy, index) => ({ copy, offsetBytes: 4096 + index * 4096,
      liblpAccepted: true, auditBoundsSupported: true, geometry: g })),
    geometryViews: ['primary', 'backup'].map(copy => ({ copy, geometry: g, metadataEndBytes: 274432,
      copies: [0, 1].flatMap(slot => ['primary', 'backup'].map(copy => ({ copy, slot, offsetBytes: 12288 + 65536 * slot + (copy === 'backup' ? 131072 : 0),
        safetyPreflightPassed: true, liblpCalled: true, liblpAccepted: true, metadata: topology(), serializedSha256: 'a'.repeat(64) }))) })),
    serializedMetadataRead: true, memoryControls: { corruptHeaderChecksumRejected: true, corruptTablesChecksumRejected: true,
      truncatedMetadataRejected: true, corruptGeometryChecksumRejected: true } };
  validateDecodedReport(fixture);
  for (const modify of [r => r.geometryCopies.pop(), r => r.geometryViews.pop(), r => r.geometryViews[0].copies.pop(),
    r => { r.geometryViews[0].copies[1] = r.geometryViews[0].copies[0]; }, r => { r.geometryViews[0].copies[0].slot = 2; },
    r => { r.geometryViews[0].copies[0].offsetBytes++; }, r => { r.geometryViews[0].copies[0].safetyPreflightPassed = false; },
    r => { r.geometryViews[0].copies[0].liblpAccepted = false; }, r => { r.memoryControls = {}; },
    r => { delete r.memoryControls.truncatedMetadataRejected; }, r => { r.serializedMetadataRead = false; },
    r => { r.defaultPartitionOpenerUsed = true; }, r => { r.readerRevision = 'b'.repeat(40); }]) {
    const r = structuredClone(fixture); modify(r); assert.throws(() => validateDecodedReport(r));
  }
});

test('workflow guards before checkout has read-only permissions and uploads no archive images source checkout or caches', () => {
  const workflow = fs.readFileSync(path.join(project, '.github/workflows/stock-liblp-geometry-audit.yml'), 'utf8');
  const jobMinutes = Number(workflow.match(/^    timeout-minutes: (\d+)$/m)?.[1]);
  assert.equal(STOCK_TRANSFER.wholeMs, 150 * 60 * 1000);
  assert.equal(jobMinutes, 240);
  assert.equal(jobMinutes * 60 * 1000 - STOCK_TRANSFER.wholeMs, 90 * 60 * 1000);
  assert.ok(workflow.indexOf('id: guard') < workflow.indexOf('actions/checkout'));
  assert.match(workflow, /runs-on: ubuntu-24\.04/); assert.match(workflow, /contents: read/);
  assert.doesNotMatch(workflow, /workflow_run:|schedule:|actions: write|contents: write|actions\/cache|download-artifact|roms\.json|\.compat-input/);
  assert.equal((workflow.match(/uses: actions\/upload-artifact/g) ?? []).length, 2);
  assert.match(workflow, /\/reports\//); assert.match(workflow, /\/evidence\//);
  assert.doesNotMatch(workflow, /path:.*(?:\/inputs\/|\.tgz|\.img|\/aosp\/|\/build\/)/);
});

test('hosted guard rejects Android self-hosted repository/path/input drift and local CLI writes nothing', () => {
  const env = { GITHUB_ACTIONS: 'true', RUNNER_OS: 'Linux', RUNNER_ENVIRONMENT: 'github-hosted', GITHUB_REPOSITORY: 'lyanteo/vayu-miui-a10',
    GITHUB_RUN_ID: '123', GITHUB_RUN_ATTEMPT: '1', GITHUB_SHA: 'a'.repeat(40), GITHUB_WORKSPACE: project, RUNNER_TEMP: '/hosted/tmp' };
  requireStockRunner(env, 'linux', 'x64');
  for (const [key, value] of [['GITHUB_ACTIONS', 'false'], ['RUNNER_ENVIRONMENT', 'self-hosted'], ['GITHUB_REPOSITORY', 'other/repo'],
    ['GITHUB_WORKSPACE', '/elsewhere'], ['GITHUB_SHA', 'abc'], ['GITHUB_RUN_ATTEMPT', '0'], ['RUNNER_TEMP', '/hosted/a/../tmp'],
    ['STOCK_LIBLP_ARCHIVE_SHA256', 'invented']]) assert.throws(() => requireStockRunner({ ...env, [key]: value }, 'linux', 'x64'));
  assert.throws(() => requireStockRunner(env, 'android', 'arm64'));
  const before = fs.readdirSync(project).filter(n => n.startsWith('stock-liblp-geometry-audit'));
  const moduleUrl = new URL('../scripts/stock-liblp-geometry-audit.mjs', import.meta.url).href;
  for (const args of [[path.join(project, 'scripts/stock-liblp-geometry-audit.mjs')], ['--input-type=module', '-e',
    `import { auditStockInputs, initialStockReport } from ${JSON.stringify(moduleUrl)};
     auditStockInputs(initialStockReport(process.env), {}).catch(error => { console.error(error.message); process.exitCode = 1; });`],
    ['--input-type=module', '-e', `import { downloadStockArchiveFile } from ${JSON.stringify(moduleUrl)};
     downloadStockArchiveFile('/unselected-local-file', '').catch(error => { console.error(error.message); process.exitCode = 1; });`],
    ['--input-type=module', '-e', `import { replayStockReallocation } from ${JSON.stringify(moduleUrl)};
     replayStockReallocation('/never-open', '/never-open', {}, '/never-create', '/never-create', 0)
       .catch(error => { console.error(error.message); process.exitCode = 1; });`]]) {
    const result = spawnSync(process.execPath, args, { encoding: 'utf8', env: { ...process.env, GITHUB_ACTIONS: 'false' }, timeout: 10000 });
    assert.equal(result.status, 1); assert.match(result.stderr, /GitHub-hosted/);
  }
  assert.deepEqual(fs.readdirSync(project).filter(n => n.startsWith('stock-liblp-geometry-audit')), before);
});
