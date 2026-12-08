import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { Readable } from 'node:stream';
import { createGunzip, gzipSync } from 'node:zlib';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import { STOCK_SOURCE, STOCK_LIMITS, STOCK_PINS, STOCK_CLOSED_GATES, OTA_COMPONENTS, requireStockRunner,
  validateDownloadHeaders, validateArchiveIdentity, safeTarName, parsePax, scanTar, imageMember, selectCandidates,
  componentBinding, classifyImage, geometryBounds, metadataBounds, verifySerializedChecksums, sparseHeader,
  sparseChunk, validateTopology, validateDecodedReport, auditStockInputs, initialStockReport,
  writeFinalStockOutputs } from '../scripts/stock-liblp-geometry-audit.mjs';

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

test('native harness pins read APIs denies default opener preserves raw flags and actually defines negative controls', () => {
  const cpp = fs.readFileSync(path.join(project, 'compat/stock-liblp-geometry-audit/harness.cpp'), 'utf8');
  for (const api of ['ReadFromImageFile(fd)', 'ReadPrimaryGeometry', 'ReadBackupGeometry', 'ReadPrimaryMetadata', 'ReadBackupMetadata',
    'ReadMetadata(opener, "archive-super", slot)', 'ParseGeometry', 'ParseMetadata', 'F_DUPFD_CLOEXEC', 'sparse_file_import(input, true, true)']) assert.ok(cpp.includes(api), api);
  assert.doesNotMatch(cpp, /lp::PartitionOpener|MetadataBuilder|FlashPartitionTable|UpdatePartitionTable|WriteToImageFile|\/dev\/block/);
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
function orchestrationFixture({ extra, mode = () => 'ok', removalFails = false, diagnosticFails = false, closeFails = false, inspectFails = false } = {}) {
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
    download: async () => ({ bytes: STOCK_SOURCE.bytes, md5: STOCK_SOURCE.md5, sha256: 'b'.repeat(64) }),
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
  for (const [gate, closed] of Object.entries(STOCK_CLOSED_GATES)) assert.equal(fixture.report[gate], closed, gate);
  if (fixture.outputs.has(fixture.reportPath)) {
    const persisted = JSON.parse(fixture.outputs.get(fixture.reportPath));
    assert.equal(persisted.archiveDefinedGeometryKnown, false); assert.match(persisted.status, /^blocked-/);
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
  assert.equal(fixture.nativeCalls.length, 1); assert.deepEqual(fixture.attempts, { summary: 1, report: 1 });
  for (const [gate, closed] of Object.entries(STOCK_CLOSED_GATES)) assert.equal(fixture.report[gate], closed, gate);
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
     auditStockInputs(initialStockReport(process.env), {}).catch(error => { console.error(error.message); process.exitCode = 1; });`]]) {
    const result = spawnSync(process.execPath, args, { encoding: 'utf8', env: { ...process.env, GITHUB_ACTIONS: 'false' }, timeout: 10000 });
    assert.equal(result.status, 1); assert.match(result.stderr, /GitHub-hosted/);
  }
  assert.deepEqual(fs.readdirSync(project).filter(n => n.startsWith('stock-liblp-geometry-audit')), before);
});
