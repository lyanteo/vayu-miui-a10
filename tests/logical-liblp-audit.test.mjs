import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { deflateRawSync } from 'node:zlib';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import { CANDIDATE_PINS, LOGICAL } from '../scripts/build-avb-candidate.mjs';
import { ALLOCATION_LAYOUT, ALLOCATION_PINS, ALLOCATION_CLOSED_GATES } from '../scripts/logical-avb-allocation.mjs';
import { PARTITION_INPUTS } from '../scripts/assemble-partitions.mjs';
import { LIBLP_PINS, LIBLP_SOURCE, LIBLP_STOCK_ARTIFACT, LIBLP_SCENARIOS, LIBLP_PUBLIC_METADATA_SLOT_LIMIT, LIBLP_CLOSED_GATES, requiredLiblpInput, requireLiblpRunner,
  validateAllocationRun, validateAllocationReport, authenticateAllocationPair, authenticateAllocationReport, validateStockReport, nativeContract,
  zipEnd, zip64End, zipDirectory, zipMemberOffset, decodeZipMember, selectArtifact, rangeArchive, validateNativeReport, describeNativeCommandResult } from '../scripts/logical-liblp-audit.mjs';

const project = fileURLToPath(new URL('..', import.meta.url)).replace(/\/$/, '');
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
// Source-only semantic fixtures. No mock allocator is built or executed here.
function reportFixture() {
  return { schema: 1, run: LIBLP_SOURCE.run, commit: LIBLP_SOURCE.commit, target: 'vayu', android: '10',
    status: 'five-image-diagnostic-assembly-numeric-avb-reserves-verified-geometry-unproved',
    artifact: LIBLP_SOURCE.componentsArtifact.name, ...ALLOCATION_CLOSED_GATES,
    source: { reportPins: structuredClone(ALLOCATION_PINS), components: structuredClone(PARTITION_INPUTS),
      base: structuredClone(CANDIDATE_PINS.base), donor: structuredClone(CANDIDATE_PINS.donor), relocationOptionOnly: true },
    logicalImageAssemblyComplete: true, partitionSizeFinalized: true, numericReserveOnly: true, allFiveImagesMeasured: true,
    outputImageHashesEqualSource: true, payloadsTruncated: false, imagesPadded: false,
    sourceCachesAndArtifactsUnchanged: true, sourceCachesUsed: false, sourceCachesModified: false,
    images: LOGICAL.map(name => ({ name, bytes: ALLOCATION_PINS.images[name].bytes, sha256: ALLOCATION_PINS.images[name].sha256,
      ...LIBLP_SOURCE.measured[name], preservedPrefixSha256: 'a'.repeat(64), actualToolOutputVerified: true,
      entireSourceImageByteIdentical: true, payloadPrefixByteIdentical: true, numericReserveOnly: true,
      partitionSizeFinalized: true, liblpGeometryValidated: false, shrinkingPermitted: false,
      alignmentBytes: 4096, filesystemBytes: LIBLP_SOURCE.measured[name].dataBytes, maxImageBytes: LIBLP_SOURCE.measured[name].dataBytes,
      avbReady: false, source: { run: ALLOCATION_PINS.images[name].run, directory: ALLOCATION_PINS.images[name].directory } })),
    allocation: { logicalPartitionBytes: LIBLP_SOURCE.totalPartitionBytes, remainingBytes: LIBLP_SOURCE.groupSlackBytes,
      group: ALLOCATION_LAYOUT.group, groupLimitBytes: ALLOCATION_LAYOUT.proposedGroupLimitBytes,
      liblpControlBuilt: false, liblpControlExecuted: false, liblpGeometryValidated: false, finalPartitionAllocationValidated: false } };
}
function runFixture() {
  return { id: Number(LIBLP_SOURCE.run), status: 'completed', conclusion: 'success', head_sha: LIBLP_SOURCE.commit,
    repository: { full_name: 'lyanteo/vayu-miui-a10' }, path: '.github/workflows/logical-avb-allocation.yml', event: 'workflow_dispatch' };
}

test('liblp source pins bind the requested complete R commit/tree and every actual allocator reader writer translation unit', () => {
  assert.equal(LIBLP_PINS.core.revision, '6072de17cd812daf238092695f26a552d3122f8c');
  assert.equal(LIBLP_PINS.core.tree, 'a8c5c6b5144cb27cd55cb602c231840dd3d1905e');
  assert.equal(LIBLP_PINS.core.anchors['fs_mgr/liblp/builder.cpp'], '76fa481eadb5f0348f0cf6dabc032c5caad5ef2c42b201cdcae05dc8b2353b90');
  const cmake = fs.readFileSync(new URL('../compat/logical-liblp-audit/CMakeLists.txt', import.meta.url), 'utf8');
  for (const file of ['builder.cpp', 'images.cpp', 'partition_opener.cpp', 'property_fetcher.cpp', 'reader.cpp', 'utility.cpp', 'writer.cpp']) {
    assert.match(LIBLP_PINS.core.anchors[`fs_mgr/liblp/${file}`], /^[a-f0-9]{64}$/);
    assert.ok(cmake.includes(`fs_mgr/liblp/${file}`));
  }
  for (const provider of ['base/logging.cpp', 'libsparse/sparse.cpp', 'liblog/logger_write.cpp', 'libcrypto_utils/android_pubkey.c']) assert.ok(cmake.includes(provider));
  assert.ok(cmake.includes('ext4_utils/ext4_utils.cpp')); assert.ok(cmake.includes('src/format.cc'));
  assert.ok(cmake.includes('aosp_boringssl_crypto')); assert.ok(cmake.includes('android-sources.cmake'));
  assert.doesNotMatch(cmake, /find_package\(OpenSSL|OpenSSL::Crypto/);
  assert.match(cmake, /target_link_libraries\(aosp_crypto_utils PUBLIC aosp_boringssl_crypto\)/);
  assert.match(cmake, /crypto_sources_linux_x86_64/);
  assert.match(fs.readFileSync(new URL('../scripts/logical-liblp-audit.mjs', import.meta.url), 'utf8'), /fmtlib: path\.join\(aosp, 'fmtlib'\), boringssl: path\.join\(aosp, 'boringssl'\)/);
  assert.equal(LIBLP_PINS.boringssl.revision, '0b4ad5e5d41c6ad91df11cdd414d2040644380b8');
  assert.equal(LIBLP_PINS.boringssl.tree, '114480b59ffab1949f4e86e057fc54b35d047282');
  assert.equal(LIBLP_PINS.boringssl.anchors['src/include/openssl/rsa.h'], '0407e890e52fe146002f8ea3b01bea0f5105b96b2bfad977ffa6a8c0abb643cd');
  assert.equal(LIBLP_PINS.boringssl.anchors['src/crypto/fipsmodule/bn/internal.h'], '3e934b5e277ba30d87ad2d744ccaca6960cc5ecb70dd34757f36c1d4395a99c8');
  assert.equal(LIBLP_PINS.boringssl.anchors['src/crypto/fipsmodule/bn/asm/x86_64-gcc.c'], '9b0a45d6ed9681dce46b4703edbce634cdd525532fa64d35c2b9d88c04503722');
  assert.equal(LIBLP_PINS.boringssl.anchors['src/crypto/fipsmodule/bn/generic.c'], '64fc81bacc3f5098a3736ed234189f86e681841ecead5f30a2bee7c81e743649');
  assert.equal(LIBLP_PINS.boringssl.anchors['src/crypto/fipsmodule/bn/mul.c'], 'eee169dd05f8190fe7ba723de44744f01621dbebe2e69a19a385a6e430104820');
  assert.equal(LIBLP_PINS.boringssl.anchors['src/crypto/x509/t_x509.c'], '4bf058acf71d35da8b6b2ba5b1d82b7543233293ad465ebfd7d6346870d5cfb5');
  const boringsslOptions = cmake.match(/target_compile_options\(aosp_boringssl_crypto PRIVATE([\s\S]*?)\)/)?.[1] ?? '';
  assert.match(boringsslOptions, /-Werror/);
  assert.doesNotMatch(boringsslOptions, /-Wno-error=array-parameter|-Wno-array-parameter/);
  assert.match(cmake, /if\(CMAKE_C_COMPILER_ID STREQUAL "Clang" AND CMAKE_C_COMPILER_VERSION VERSION_GREATER_EQUAL 15\)\s+target_compile_options\(aosp_boringssl_crypto PRIVATE\s+"\$<\$<COMPILE_LANGUAGE:C>:-Wno-error=array-parameter>"\)\s+endif\(\)/);
  assert.doesNotMatch(cmake, /add_compile_options\([^)]*-Wno-error=array-parameter/);
  assert.match(cmake, /if\(CMAKE_C_COMPILER_ID STREQUAL "Clang" AND CMAKE_C_COMPILER_VERSION VERSION_GREATER_EQUAL 13\)\s+set_property\(SOURCE "\$\{boringssl\}\/src\/crypto\/x509\/t_x509\.c" APPEND PROPERTY\s+COMPILE_OPTIONS "\$<\$<COMPILE_LANGUAGE:C>:-Wno-error=unused-but-set-variable>"\)\s+endif\(\)/);
  assert.equal((cmake.match(/-Wno-error=unused-but-set-variable/g) ?? []).length, 1);
  assert.doesNotMatch(cmake, /(?:add_compile_options|target_compile_options)\([^)]*-Wno-error=unused-but-set-variable/);
  assert.doesNotMatch(cmake, /-Wno-unused-but-set-variable|-Wno-unused(?:\s|\))|-Wno-error(?:\s|\))/);
  for (const pin of [LIBLP_PINS.core, LIBLP_PINS.extras, LIBLP_PINS.fmtlib, LIBLP_PINS.boringssl]) {
    assert.match(pin.revision, /^[a-f0-9]{40}$/); assert.match(pin.tree, /^[a-f0-9]{40}$/);
    for (const value of Object.values(pin.anchors)) assert.match(value, /^[a-f0-9]{64}$/);
  }
});

test('native geometry interface checks bind the exact real format aggregate reader and writer headers', () => {
  // The harness checks C++ types/signatures with static_assert on the runner.
  // This test binds those real headers; optional small source text is hashed,
  // never compiled against a replacement declaration or local header stub.
  const headers = {
    'fs_mgr/liblp/include/liblp/metadata_format.h': '5214bd291f5a7ea14b7ff110195e884d377fbbae87ba44d9e1513a1e7481c470',
    'fs_mgr/liblp/include/liblp/liblp.h': 'e49ca6766881990223410a73d505fe104a1376d8e3a94b736da456f3bc830cad',
    'fs_mgr/liblp/reader.h': 'c9477ff9a0d3237bedfc84bb6ddef1c2d2a652d45c556b12d83af4ff203586cb',
    'fs_mgr/liblp/writer.h': '62e314ebcf8da2be19622662b6592df91a5edcd1fe22255f85ef4bba1eae7cd5',
  };
  for (const [member, expected] of Object.entries(headers)) {
    assert.equal(LIBLP_PINS.core.anchors[member], expected);
    if (process.env.LIBLP_AUDIT_HEADER_ROOT) {
      assert.equal(hash(fs.readFileSync(path.join(process.env.LIBLP_AUDIT_HEADER_ROOT, member))), expected);
    }
  }
});

test('liblp host standard header inclusion is confined to the unchanged utility translation unit', () => {
  assert.equal(LIBLP_PINS.core.anchors['fs_mgr/Android.bp'], '5d996c15a7d39c0e5f778c7d47d97a07020001931d6253450b4558c9f9ef3d35');
  assert.equal(LIBLP_PINS.core.anchors['fs_mgr/liblp/Android.bp'], '5832804ddc9d7b9c770a5edefe277475cd37600ddcf27cef2770c7c3232af302');
  assert.equal(LIBLP_PINS.core.anchors['fs_mgr/liblp/utility.cpp'], '776f5c2436596b21d49a187f5683cc88f08bd0cba14cdf5d39fd32e790c49ee3');
  assert.equal(LIBLP_PINS.core.anchors['fs_mgr/liblp/utility.h'], 'c1fe7b3805e3c5e6d4a2672bb562f5dd04dfa3bac9e1676b8c2f9e7dc62778cc');
  const cmake = fs.readFileSync(new URL('../compat/logical-liblp-audit/CMakeLists.txt', import.meta.url), 'utf8');
  assert.match(cmake, /set_property\(SOURCE "\$\{core\}\/fs_mgr\/liblp\/utility\.cpp" APPEND PROPERTY\s+COMPILE_OPTIONS -include algorithm\)/);
  assert.equal((cmake.match(/-include\b/g) ?? []).length, 1);
  const sources = cmake.match(/add_library\(aosp_lp STATIC([\s\S]*?)\)/)?.[1] ?? '';
  assert.deepEqual([...sources.matchAll(/"\$\{core\}\/fs_mgr\/liblp\/([^"\n]+)"/g)].map(match => match[1]),
    ['builder.cpp', 'images.cpp', 'partition_opener.cpp', 'property_fetcher.cpp', 'reader.cpp', 'utility.cpp', 'writer.cpp']);
});

test('dispatch has no guessed/default source result and requires both actual pinned inputs', () => {
  const valid = { LIBLP_ALLOCATION_RUN: LIBLP_SOURCE.run, LIBLP_ALLOCATION_REPORT_SHA256: LIBLP_SOURCE.reportSha256 };
  assert.equal(requiredLiblpInput(valid).run, '48045738217');
  for (const env of [{}, { LIBLP_ALLOCATION_RUN: LIBLP_SOURCE.run }, { LIBLP_ALLOCATION_REPORT_SHA256: LIBLP_SOURCE.reportSha256 },
    { ...valid, LIBLP_ALLOCATION_RUN: '48017428758' }, { ...valid, LIBLP_ALLOCATION_REPORT_SHA256: 'a'.repeat(64) }]) assert.throws(() => requiredLiblpInput(env));
  const workflow = fs.readFileSync(new URL('../.github/workflows/logical-liblp-audit.yml', import.meta.url), 'utf8');
  assert.equal((workflow.match(/required: true/g) ?? []).length, 2);
  assert.doesNotMatch(workflow, /default:|actions\/download-artifact|super\.img|workflow_run:/);
  assert.doesNotMatch(workflow, /libssl-dev/);
  assert.ok(workflow.indexOf('id: guard') < workflow.indexOf('actions/checkout'));
  assert.ok(workflow.indexOf('logical-liblp-audit.mjs prepare') < workflow.indexOf('sudo apt-get'));
});

test('allocation run authentication rejects active failed duplicate-workflow and wrong-commit sources', () => {
  validateAllocationRun(runFixture());
  for (const mutate of [r => { r.id++; }, r => { r.status = 'in_progress'; }, r => { r.conclusion = 'failure'; },
    r => { r.head_sha = 'a'.repeat(40); }, r => { r.repository.full_name = 'other/repo'; },
    r => { r.path = '.github/workflows/partition-assembly.yml'; }, r => { r.event = 'push'; }]) {
    const run = runFixture(); mutate(run); assert.throws(() => validateAllocationRun(run));
  }
});

test('actual producer measurements include vendor preserved data smaller than the whole unchanged source', () => {
  const report = reportFixture(), images = validateAllocationReport(report);
  assert.equal(images.length, 5);
  assert.equal(images[3].dataBytes, 1585115136); assert.equal(images[3].bytes, 1610612736);
  assert.equal(images[3].partitionSizeBytes, images[3].bytes);
  assert.equal(images[4].dataBytes, 1073152); assert.equal(images[4].avbReserveBytes, 106496);
  assert.equal(LIBLP_SOURCE.totalPartitionBytes, 7488376832); assert.equal(LIBLP_SOURCE.groupSlackBytes, 1634234368);
});

test('source contract rejects reserve drift stale four-image inputs wrong source hashes or invented native verification', () => {
  for (const mutate of [
    r => { r.images.pop(); }, r => { r.images.reverse(); }, r => { r.images[1] = r.images[0]; },
    r => { r.images[0].partitionSizeBytes += 4096; }, r => { r.images[3].dataBytes = r.images[3].bytes; },
    r => { r.images[4].avbReserveBytes = null; }, r => { r.images[0].sha256 = 'b'.repeat(64); },
    r => { r.images[0].actualToolOutputVerified = false; }, r => { r.images[0].preservedPrefixSha256 = null; },
    r => { r.images[0].entireSourceImageByteIdentical = false; }, r => { r.images[0].source.run = '1'; },
    r => { r.source.reportPins.relocation.commit = 'a'.repeat(40); }, r => { r.optionSelected = true; },
    r => { r.sourceCachesAndArtifactsUnchanged = false; }, r => { r.allocation.liblpControlExecuted = true; },
    r => { r.finalPartitionAllocationValidated = true; }, r => { r.allocation.remainingBytes++; },
    r => { r.outputImageHashesEqualSource = false; }, r => { r.source.relocationOptionOnly = false; },
  ]) { const report = reportFixture(); mutate(report); assert.throws(() => validateAllocationReport(report)); }
  const synthetic = Buffer.from(JSON.stringify(reportFixture()));
  assert.notEqual(hash(synthetic), LIBLP_SOURCE.reportSha256);
  assert.throws(() => authenticateAllocationPair(synthetic, synthetic, Buffer.from('{}')), /Actual report SHA-256/);
});

const actualRoot = process.env.LIBLP_AUDIT_SOURCE_REPORTS;
test('available small real producer reports pass semantic checks while the independent manifest remains mandatory',
  { skip: !actualRoot }, () => {
    const reportBytes = fs.readFileSync(path.join(actualRoot, 'partition-assembly.json'));
    const integrity = fs.readFileSync(path.join(actualRoot, 'source-integrity.json'));
    assert.equal(hash(reportBytes), LIBLP_SOURCE.reportSha256); assert.equal(hash(integrity), LIBLP_SOURCE.integritySha256);
    validateAllocationReport(JSON.parse(reportBytes));
    authenticateAllocationReport(reportBytes, integrity);
    assert.throws(() => authenticateAllocationReport(Buffer.concat([reportBytes, Buffer.from('\n')]), integrity));
    // A duplicate is a unit-test fixture for byte identity. Production obtains
    // the independent manifest from the separate component artifact by range.
    const result = authenticateAllocationPair(reportBytes, Buffer.from(reportBytes), integrity);
    assert.equal(result.integrity.files.length, 11);
    for (const manifest of [Buffer.alloc(0), Buffer.concat([reportBytes, Buffer.from('\n')]), Buffer.from('{}')]) {
      assert.throws(() => authenticateAllocationPair(reportBytes, manifest, integrity));
    }
    assert.throws(() => authenticateAllocationPair(reportBytes, reportBytes, Buffer.concat([integrity, Buffer.from('\n')])));
    const bad = Buffer.from(reportBytes); bad[bad.length - 2] ^= 1;
    assert.throws(() => authenticateAllocationPair(bad, bad, integrity));
  });

test('stock geometry declarations cannot be authenticated from arbitrary JSON or a numeric sum', () => {
  for (const bytes of [Buffer.from('{}'), Buffer.from(JSON.stringify(ALLOCATION_LAYOUT)), Buffer.alloc(2 * 1024 * 1024 + 1)]) {
    assert.throws(() => validateStockReport(bytes), /Exact stock/);
  }
  assert.equal(LIBLP_CLOSED_GATES.stockLpdumpObtained, false); assert.equal(LIBLP_CLOSED_GATES.hardwareGeometryValidated, false);
  assert.equal(LIBLP_SCENARIOS.length, 4); assert.deepEqual(LIBLP_SCENARIOS.map(s => s.metadataSlots), [2, 3, 2, 3]);
});

test('native contract carries actual measured sizes and provenance without inventing extent geometry', () => {
  const images = validateAllocationReport(reportFixture()), text = nativeContract(images);
  assert.match(text, new RegExp(LIBLP_SOURCE.reportSha256));
  assert.ok(text.includes('vendor 1610612736 1585115136 1610612736 '));
  assert.ok(text.includes('odm 1179648 1073152 1179648 '));
  assert.ok(text.includes('262144 3 1048576 0 4096\n'));
  assert.doesNotMatch(text, /startSector|firstLogicalSector|extent|\/dev\//);
  images[0].partitionSizeBytes += 4096; assert.throws(() => nativeContract(images));
});

function crc32(bytes) {
  let value = 0xffffffff;
  for (const b of bytes) { value ^= b; for (let bit = 0; bit < 8; bit++) value = value >>> 1 ^ (value & 1 ? 0xedb88320 : 0); }
  return (value ^ 0xffffffff) >>> 0;
}
function smallZip(members = [{ name: 'partition-manifest.json', bytes: Buffer.from('small metadata only'), method: 8 }]) {
  const files = [], directory = []; let offset = 0;
  for (const { name, bytes, method = 8 } of members) {
    const nameBytes = Buffer.from(name), compressed = method === 8 ? deflateRawSync(bytes) : bytes, crc = crc32(bytes);
    const local = Buffer.alloc(30); local.writeUInt32LE(0x04034b50); local.writeUInt16LE(method, 8);
    local.writeUInt32LE(crc, 14); local.writeUInt32LE(compressed.length, 18); local.writeUInt32LE(bytes.length, 22); local.writeUInt16LE(nameBytes.length, 26);
    const central = Buffer.alloc(46); central.writeUInt32LE(0x02014b50); central.writeUInt16LE(method, 10);
    central.writeUInt32LE(crc, 16); central.writeUInt32LE(compressed.length, 20); central.writeUInt32LE(bytes.length, 24);
    central.writeUInt16LE(nameBytes.length, 28); central.writeUInt32LE(offset, 42);
    files.push(local, nameBytes, compressed); directory.push(central, nameBytes); offset += local.length + nameBytes.length + compressed.length;
  }
  const central = Buffer.concat(directory), end = Buffer.alloc(22); end.writeUInt32LE(0x06054b50);
  end.writeUInt16LE(members.length, 8); end.writeUInt16LE(members.length, 10);
  end.writeUInt32LE(central.length, 12); end.writeUInt32LE(offset, 16);
  return { bytes: Buffer.concat([...files, central, end]), central, offset };
}

test('metadata ZIP readers decode stored and deflated members with CRC and exact local-header bounds', () => {
  for (const method of [0, 8]) {
    const value = Buffer.from('bounded ordinary source report'), zip = smallZip([{ name: 'partition-manifest.json', bytes: value, method }]);
    const end = zipEnd(zip.bytes.subarray(-22), zip.bytes.length - 22, zip.bytes.length);
    const entry = zipDirectory(zip.central, end).get('partition-manifest.json');
    const data = zipMemberOffset(zip.bytes.subarray(0, 30 + entry.name.length), entry, zip.offset);
    assert.deepEqual(decodeZipMember(zip.bytes.subarray(data, data + entry.compressed), entry), value);
    assert.throws(() => decodeZipMember(Buffer.alloc(entry.compressed), entry));
    assert.throws(() => decodeZipMember(Buffer.alloc(0), entry));
    assert.throws(() => decodeZipMember(Buffer.alloc(entry.compressed), { ...entry, uncompressed: 3 * 1024 * 1024 }));
    assert.throws(() => zipMemberOffset(zip.bytes.subarray(0, 30), entry, zip.offset));
    assert.throws(() => zipMemberOffset(zip.bytes.subarray(0, 30 + entry.name.length), { ...entry, name: 'system.img' }, zip.offset));
  }
});

test('ZIP directory rejects traversal duplicates encrypted members split disks and malformed offsets', () => {
  for (const name of ['../partition-manifest.json', '/partition-manifest.json', 'x/../partition-manifest.json']) {
    const zip = smallZip([{ name, bytes: Buffer.from('x') }]);
    const end = zipEnd(zip.bytes.subarray(-22), zip.bytes.length - 22, zip.bytes.length);
    assert.throws(() => zipDirectory(zip.central, end));
  }
  const duplicate = smallZip([{ name: 'a', bytes: Buffer.from('x') }, { name: 'a', bytes: Buffer.from('y') }]);
  assert.throws(() => zipDirectory(duplicate.central, zipEnd(duplicate.bytes.subarray(-22), duplicate.bytes.length - 22, duplicate.bytes.length)));
  const zip = smallZip(), end = zipEnd(zip.bytes.subarray(-22), zip.bytes.length - 22, zip.bytes.length);
  for (const mutate of [b => b.writeUInt16LE(1, 8), b => b.writeUInt16LE(1, 34), b => b.writeUInt32LE(zip.offset, 42),
    b => b.writeUInt16LE(65535, 28), b => b.writeUInt16LE(99, 10), b => b.writeUInt32LE(0xffffffff, 24)]) {
    const central = Buffer.from(zip.central); mutate(central); assert.throws(() => zipDirectory(central, end));
  }
  const split = Buffer.from(zip.bytes.subarray(-22)); split.writeUInt16LE(1, 4);
  assert.throws(() => zipEnd(split, zip.bytes.length - 22, zip.bytes.length));
  assert.throws(() => zipEnd(Buffer.alloc(22), 0, 22));
});

test('ZIP64 records preserve real 4.4 GB source-size declarations without allocating image-sized buffers', () => {
  const name = Buffer.from('system.img'), extra = Buffer.alloc(12), central = Buffer.alloc(46);
  central.writeUInt32LE(0x02014b50); central.writeUInt16LE(8, 10); central.writeUInt32LE(100, 20);
  central.writeUInt32LE(0xffffffff, 24); central.writeUInt16LE(name.length, 28); central.writeUInt16LE(extra.length, 30);
  extra.writeUInt16LE(1); extra.writeUInt16LE(8, 2); extra.writeBigUInt64LE(4429185024n, 4);
  const directory = Buffer.concat([central, name, extra]);
  assert.equal(zipDirectory(directory, { count: 1, offset: 1000, size: directory.length, end: 2000 }).get('system.img').uncompressed, 4429185024);
  const huge = Buffer.from(directory); huge.writeBigUInt64LE(9007199254740992n, 46 + name.length + 4);
  assert.throws(() => zipDirectory(huge, { count: 1, offset: 1000, size: huge.length, end: 2000 }), /Unsafe ZIP64/);
  const z64 = Buffer.alloc(56); z64.writeUInt32LE(0x06064b50); z64.writeBigUInt64LE(44n, 4);
  z64.writeBigUInt64LE(6n, 24); z64.writeBigUInt64LE(6n, 32); z64.writeBigUInt64LE(1000n, 40); z64.writeBigUInt64LE(2000n, 48);
  assert.deepEqual(zip64End(z64, 3000), { count: 6, size: 1000, offset: 2000, end: 3000 });
  const eocd = Buffer.alloc(22); eocd.writeUInt32LE(0x06054b50); eocd.writeUInt16LE(0xffff, 8); eocd.writeUInt16LE(0xffff, 10);
  assert.deepEqual(zipEnd(eocd, 4000, 4022), { zip64LocatorOffset: 3980, end: 4000 });
  const locator = Buffer.alloc(20); locator.writeUInt32LE(0x07064b50); locator.writeBigUInt64LE(3924n, 8); locator.writeUInt32LE(1, 16);
  assert.deepEqual(zipEnd(Buffer.concat([locator, eocd]), 3980, 4022), { zip64Offset: 3924, end: 3980 });
});

test('actual parent-probed report tail binds the 22-byte absolute range and exact archive directory offsets', () => {
  // Parent's read-only report-artifact probe: 206, Content-Range
  // bytes 12424-12445/12446, Content-Length22, body22. No image read.
  const tail = Buffer.from('504b05060000000004000400090100007f2f00000000', 'hex');
  assert.equal(tail.length, 22);
  const size = LIBLP_SOURCE.reportsArtifact.sizeInBytes;
  assert.deepEqual(zipEnd(tail, size - 22, size), { count: 4, size: 265, offset: 12159, end: 12424 });
  const script = fs.readFileSync(new URL('../scripts/logical-liblp-audit.mjs', import.meta.url), 'utf8');
  assert.doesNotMatch(script, /bytes=-22/);
  assert.ok(script.indexOf('authenticateAllocationReport(reportBytes, integrityBytes);')
    < script.indexOf('const components = await rangeArchive('));
});

test('Azure-style suffix rejection does not affect strict absolute metadata ranges or request logical image members', async t => {
  const zip = smallZip([{ name: 'system.img', bytes: Buffer.alloc(8192, 0x63), method: 0 },
    { name: 'partition-manifest.json', bytes: Buffer.from('actual small manifest unit fixture'), method: 8 }]);
  const requests = [], manifestAt = 30 + 'system.img'.length + 8192;
  t.mock.method(globalThis, 'fetch', async (url, options) => {
    if (String(url).startsWith('https://api.github.com/')) return new Response('', { status: 302, headers: { location: 'https://fixture.blob.core.windows.net/fixture?sig=not-a-credential' } });
    assert.equal(options.headers.authorization, undefined);
    const range = options.headers.range; requests.push(range);
    if (range === 'bytes=-22') return new Response('Azure-style ignored suffix control', { status: 200 });
    assert.equal(options.headers['accept-encoding'], 'identity');
    const [start, end] = /^bytes=(\d+)-(\d+)$/.exec(range).slice(1).map(Number);
    assert.ok(start >= manifestAt, `image data range requested: ${range}`);
    return new Response(zip.bytes.subarray(start, end + 1), { status: 206, headers: {
      'content-range': `bytes ${start}-${end}/${zip.bytes.length}`, 'content-length': String(end - start + 1) } });
  });
  const suffix = await fetch('https://fixture.blob.core.windows.net/fixture', { headers: { range: 'bytes=-22' } });
  assert.equal(suffix.status, 200); await suffix.body.cancel();
  requests.length = 0;
  const archive = await rangeArchive({ id: 123, size_in_bytes: zip.bytes.length }, 'fixture-token', 'reports');
  assert.equal((await archive.member('partition-manifest.json')).toString(), 'actual small manifest unit fixture');
  assert.equal(requests[0], `bytes=${zip.bytes.length - 22}-${zip.bytes.length - 1}`);
  assert.ok(requests.every(range => /^bytes=\d+-\d+$/.test(range)));
  assert.equal(archive.transport.logicalImageBytesDownloaded, 0);
  assert.equal(archive.transport.archiveBytes, zip.bytes.length);
  assert.ok(archive.transport.spans.every(span => span.httpStatus === 206 && span.archiveBytes === zip.bytes.length));
  const before = requests.length;
  await assert.rejects(archive.member('system.img'), /Only named source report\/manifest/);
  assert.equal(requests.length, before);
});

test('ignored absolute range is cancelled unread with stage status span and size diagnostics without signed URL or token', async t => {
  let cancelled = false;
  t.mock.method(globalThis, 'fetch', async url => String(url).startsWith('https://api.github.com/')
    ? new Response('', { status: 302, headers: { location: 'https://fixture.blob.core.windows.net/fixture?sig=secret-signed-url' } })
    : new Response(new ReadableStream({ cancel() { cancelled = true; } }), { status: 200, headers: { 'content-length': '100' } }));
  await assert.rejects(rangeArchive({ id: 123, size_in_bytes: 100 }, 'fixture-token', 'reports'), error => {
    assert.deepEqual(error.rangeFailure, { stage: 'reports/tail', artifactId: 123, httpStatus: 200,
      requestedRange: 'bytes=78-99', authenticatedArchiveBytes: 100, reason: 'expected-206' });
    assert.match(error.message, /stage=reports\/tail.*HTTP=200.*requested=bytes=78-99/);
    assert.match(error.message, /full-archive fallback is forbidden/);
    assert.doesNotMatch(error.message, /https:|sig=|secret|fixture-token/);
    return true;
  });
  assert.equal(cancelled, true);
});

test('source artifact size is exact pinned GitHub metadata bound to its ID run and commit', () => {
  for (const pin of [LIBLP_SOURCE.reportsArtifact, LIBLP_SOURCE.componentsArtifact, LIBLP_STOCK_ARTIFACT]) {
    const artifact = { id: pin.id, name: pin.name, size_in_bytes: pin.sizeInBytes, expired: false,
      workflow_run: { id: Number(pin.run ?? LIBLP_SOURCE.run), head_sha: pin.commit ?? LIBLP_SOURCE.commit } };
    assert.equal(selectArtifact({ total_count: 1, artifacts: [artifact] }, pin).id, pin.id);
    for (const mutate of [a => { a.id++; }, a => { a.size_in_bytes++; }, a => { delete a.size_in_bytes; },
      a => { a.size_in_bytes = 9007199254740992; }, a => { a.expired = true; },
      a => { a.workflow_run.id++; }, a => { a.workflow_run.head_sha = 'a'.repeat(40); }]) {
      const invalid = structuredClone(artifact); mutate(invalid);
      assert.throws(() => selectArtifact({ total_count: 1, artifacts: [invalid] }, pin));
    }
  }
  assert.equal(LIBLP_SOURCE.reportsArtifact.sizeInBytes, 12446);
  assert.equal(LIBLP_SOURCE.componentsArtifact.sizeInBytes, 3376576991);
});

test('archive metadata size is required before network and never learned from an untrusted range response', async t => {
  let requests = 0;
  t.mock.method(globalThis, 'fetch', async () => { requests++; throw new Error('must never request'); });
  for (const artifact of [{ id: 123 }, { id: 123, size_in_bytes: 21 }, { id: 123, size_in_bytes: -1 },
    { id: 123, size_in_bytes: 9007199254740992 }, { id: 123, size_in_bytes: 9 * 1024 ** 3 }]) {
    await assert.rejects(rangeArchive(artifact, 'fixture-token'), /Authenticated bounded artifact/);
  }
  assert.equal(requests, 0);
});

test('absolute range rejects changed archive size across spans and cancels before reading the changed response', async t => {
  const zip = smallZip(); let requests = 0, cancelled = false;
  t.mock.method(globalThis, 'fetch', async (url, options) => {
    if (String(url).startsWith('https://api.github.com/')) return new Response('', { status: 302, headers: { location: 'https://fixture.blob.core.windows.net/fixture' } });
    const [start, end] = /^bytes=(\d+)-(\d+)$/.exec(options.headers.range).slice(1).map(Number);
    requests++;
    if (requests === 1) return new Response(zip.bytes.subarray(start, end + 1), { status: 206, headers: {
      'content-range': `bytes ${start}-${end}/${zip.bytes.length}`, 'content-length': '22' } });
    return new Response(new ReadableStream({ cancel() { cancelled = true; } }), { status: 206, headers: {
      'content-range': `bytes ${start}-${end}/${zip.bytes.length + 1}`, 'content-length': String(end - start + 1) } });
  });
  await assert.rejects(rangeArchive({ id: 123, size_in_bytes: zip.bytes.length }, 'fixture-token', 'reports'), error => {
    assert.equal(error.rangeFailure.stage, 'reports/directory');
    assert.equal(error.rangeFailure.reason, 'archive-size-differs-from-authenticated-metadata'); return true;
  });
  assert.equal(requests, 2); assert.equal(cancelled, true);
});

test('absolute range requires exact 206 Content-Range Content-Length encoding and streamed body length', async t => {
  for (const [reason, change] of [
    ['missing-or-malformed-content-range', { contentRange: 'untrusted signed url sig=must-not-appear' }],
    ['archive-size-differs-from-authenticated-metadata', { contentRange: 'bytes 78-99/101' }],
    ['returned-span-differs', { contentRange: 'bytes 77-98/100' }],
    ['content-length-differs', { contentLength: '100' }], ['content-length-differs', { contentLength: null }],
    ['encoded-range-forbidden', { encoding: 'gzip' }], ['truncated-body', { bodyBytes: 21 }],
    ['body-exceeds-requested-span', { bodyBytes: 23 }],
  ]) {
    const options = { contentRange: 'bytes 78-99/100', contentLength: '22', encoding: null, bodyBytes: 22, ...change };
    const mock = t.mock.method(globalThis, 'fetch', async url => {
      if (String(url).startsWith('https://api.github.com/')) return new Response('', { status: 302, headers: { location: 'https://fixture.blob.core.windows.net/fixture' } });
      const headers = { 'content-range': options.contentRange };
      if (options.contentLength !== null) headers['content-length'] = options.contentLength;
      if (options.encoding) headers['content-encoding'] = options.encoding;
      return new Response(Buffer.alloc(options.bodyBytes), { status: 206, headers });
    });
    await assert.rejects(rangeArchive({ id: 123, size_in_bytes: 100 }, 'fixture-token', 'reports'), error => {
      assert.equal(error.rangeFailure.reason, reason); assert.equal(error.rangeFailure.httpStatus, 206);
      assert.doesNotMatch(error.message, /sig=|must-not-appear|fixture-token/); return true;
    });
    mock.mock.restore();
  }
});

test('network failure cannot expose a signed artifact URL through sanitized range diagnostics', async t => {
  t.mock.method(globalThis, 'fetch', async url => {
    if (String(url).startsWith('https://api.github.com/')) return new Response('', { status: 302, headers: { location: 'https://fixture.blob.core.windows.net/fixture?sig=must-not-appear' } });
    throw new Error('fetch failed for https://fixture.blob.core.windows.net/fixture?sig=must-not-appear');
  });
  await assert.rejects(rangeArchive({ id: 123, size_in_bytes: 100 }, 'fixture-token', 'reports'), error => {
    assert.equal(error.rangeFailure.reason, 'transport-failure'); assert.equal(error.rangeFailure.httpStatus, 'unavailable');
    assert.doesNotMatch(error.message, /https:|sig=|must-not-appear/); return true;
  });
});

function nativeOutputFixture() {
  const checks = ['builderAllocated', 'groupLimitVerified', 'extentsVerified', 'alignmentVerified', 'nonoverlapVerified',
    'slackVerified', 'compactReadbackVerified', 'allSlotsReadbackVerified', 'publicReadMetadataReadbackVerified', 'importExportVerified', 'groupOverflowRejected',
    'physicalOverflowRejected', 'invalidSlotRejected', 'corruptMetadataRejected', 'corruptGeometryRejected',
    'primaryMetadataFallbackVerified', 'primaryGeometryFallbackVerified', 'independentRegularFilesVerified'];
  return { schema: 1, allocatorRevision: LIBLP_PINS.core.revision, allocationRun: LIBLP_SOURCE.run,
    allocationReportSha256: LIBLP_SOURCE.reportSha256, logicalImagePayloadsRead: false,
    hardwareGeometryValidated: false, finalPartitionAllocationValidated: false,
    scenarios: LIBLP_SCENARIOS.map(assumptions => ({ assumptions, ...Object.fromEntries(checks.map(key => [key, true])),
      rawMetadataReadbackSlots: Array.from({ length: assumptions.metadataSlots }, (_, slot) => slot),
      publicReadMetadataSlots: [0, 1], publicReadMetadataSlotLimit: 2,
      publicReadMetadataUnsupportedSlots: assumptions.metadataSlots === 3 ? [2] : [],
      usedBytes: LIBLP_SOURCE.totalPartitionBytes, groupSlackBytes: LIBLP_SOURCE.groupSlackBytes,
      firstLogicalByte: 1048576, rawPhysicalSlackBytes: 100, allocatableFreeRegionBytes: 0,
      allocatedFileBytes: 8192, logicalFileBytes: ALLOCATION_LAYOUT.superBytes,
      extents: Array(5).fill({ sourceOnlyParserFixture: true }), metadataCopies: Array(assumptions.metadataSlots * 2).fill({ sourceOnlyParserFixture: true }) })) };
}
test('native output must contain every executed control and may only validate explicitly assumed scenarios', () => {
  validateNativeReport(nativeOutputFixture());
  for (const mutate of [r => { r.allocatorRevision = 'a'.repeat(40); }, r => { r.allocationReportSha256 = 'b'.repeat(64); },
    r => { r.hardwareGeometryValidated = true; }, r => { r.finalPartitionAllocationValidated = true; },
    r => { r.logicalImagePayloadsRead = true; }, r => { r.scenarios.pop(); }, r => { r.scenarios[0].assumptions = {}; },
    r => { r.scenarios[0].corruptMetadataRejected = false; }, r => { delete r.scenarios[0].primaryMetadataFallbackVerified; },
    r => { r.scenarios[0].groupOverflowRejected = false; }, r => { r.scenarios[0].usedBytes--; },
    r => { r.scenarios[0].allocatedFileBytes = ALLOCATION_LAYOUT.superBytes; },
    r => { delete r.scenarios[0].extents; }, r => { r.scenarios[0].extents = { length: 5 }; }]) {
    const report = nativeOutputFixture(); mutate(report); assert.throws(() => validateNativeReport(report));
  }
  assert.equal(Object.values(LIBLP_CLOSED_GATES).every(value => value === false), true);
});

test('three-copy scenarios require all raw slot readbacks without claiming a third public A-B slot', () => {
  const report = nativeOutputFixture();
  validateNativeReport(report);
  assert.equal(LIBLP_PUBLIC_METADATA_SLOT_LIMIT, 2);
  assert.deepEqual(report.scenarios.map(scenario => scenario.rawMetadataReadbackSlots), [[0, 1], [0, 1, 2], [0, 1], [0, 1, 2]]);
  for (const mutate of [
    r => { r.scenarios[1].rawMetadataReadbackSlots = [0, 1]; },
    r => { r.scenarios[1].rawMetadataReadbackSlots = [0, 0, 1]; },
    r => { r.scenarios[1].publicReadMetadataSlots = [0, 1, 2]; },
    r => { r.scenarios[1].publicReadMetadataUnsupportedSlots = []; },
    r => { r.scenarios[0].publicReadMetadataUnsupportedSlots = [2]; },
    r => { r.scenarios[1].publicReadMetadataSlotLimit = 3; },
    r => { r.scenarios[0].publicReadMetadataReadbackVerified = false; },
    r => { delete r.scenarios[0].rawMetadataReadbackSlots; },
  ]) {
    const invalid = structuredClone(report); mutate(invalid);
    assert.throws(() => validateNativeReport(invalid), /Incomplete or failed actual native scenario/);
  }
});

test('command evidence distinguishes abort signal timeout spawn error and normal exit while retaining fatal CHECK text', () => {
  const diagnostic = 'logical-liblp-audit F utility.cpp:171] Check failed: slot_number == 0 || slot_number == 1';
  const abort = describeNativeCommandResult({ status: null, signal: 'SIGABRT', stdout: '', stderr: `${diagnostic}\n` }, 120000);
  assert.equal(abort.exit, null); assert.equal(abort.signal, 'SIGABRT'); assert.equal(abort.error, null);
  assert.equal(abort.timedOut, false); assert.equal(abort.timeoutMilliseconds, 120000);
  assert.deepEqual(abort.diagnostics, [diagnostic]);
  assert.deepEqual(abort.stderr, { bytes: Buffer.byteLength(`${diagnostic}\n`), sha256: hash(`${diagnostic}\n`) });
  const timeout = describeNativeCommandResult({ status: null, signal: 'SIGTERM', error: { code: 'ETIMEDOUT' } }, 120000);
  assert.equal(timeout.timedOut, true); assert.equal(timeout.error, 'ETIMEDOUT'); assert.equal(timeout.signal, 'SIGTERM');
  const spawn = describeNativeCommandResult({ status: null, signal: null, error: { code: 'ENOENT' } }, 120000);
  assert.equal(spawn.error, 'ENOENT'); assert.equal(spawn.timedOut, false);
  const exit = describeNativeCommandResult({ status: 1, signal: null, stdout: '', stderr: 'native audit error: rejected\n' }, 120000);
  assert.equal(exit.exit, 1); assert.equal(exit.signal, null); assert.equal(exit.timedOut, false);
  assert.deepEqual(exit.diagnostics, ['native audit error: rejected']);
  const unknown = describeNativeCommandResult({ status: null, signal: null }, 120000);
  assert.equal(unknown.timedOut, false); assert.deepEqual(unknown.diagnostics, []);
  const bounded = describeNativeCommandResult({ status: 1, stderr: Array(20).fill(`Check failed: ${'x'.repeat(2000)}`).join('\n') }, 120000);
  assert.equal(bounded.diagnostics.length, 12); assert.ok(bounded.diagnostics.every(line => line.length === 1600));
});

test('available actual bounded native-control evidence preserves the SIGABRT cause rather than guessing from exit null',
  { skip: !process.env.LIBLP_AUDIT_CONTROL_EVIDENCE }, () => {
    const root = process.env.LIBLP_AUDIT_CONTROL_EVIDENCE;
    const commandBytes = fs.readFileSync(path.join(root, 'native-controls.command.json'));
    const logBytes = fs.readFileSync(path.join(root, 'native-controls.log'));
    assert.equal(hash(commandBytes), 'c8b2e4c69da31859391b0e419ff797f7b8893066bf698962bf3ffe464e1636d4');
    assert.equal(hash(logBytes), '7fe915a463481f7b13f580ce0390be0edf7a415ca908e7165786dd1e1a8badce');
    const record = JSON.parse(commandBytes);
    assert.equal(record.exit, null); assert.equal(record.signal, 'SIGABRT'); assert.equal(record.error, null);
    // The old log concatenated stdout/stderr, so this parser replay claims no
    // historical stream split. The new runner records each stream separately.
    const details = describeNativeCommandResult({ status: record.exit, signal: record.signal, stdout: logBytes.toString() }, 120000);
    assert.equal(details.timedOut, false);
    assert.equal(details.diagnostics.length, 1);
    assert.match(details.diagnostics[0], /utility\.cpp:171\] Check failed: slot_number == 0 \|\| slot_number == 1/);
  });

test('hosted guard and CLI reject local Android self-hosted and other repositories before API build or fixture writes', () => {
  const env = { GITHUB_ACTIONS: 'true', RUNNER_OS: 'Linux', RUNNER_ENVIRONMENT: 'github-hosted',
    GITHUB_REPOSITORY: 'lyanteo/vayu-miui-a10', GITHUB_RUN_ID: '123', GITHUB_SHA: 'a'.repeat(40),
    GITHUB_WORKSPACE: project, RUNNER_TEMP: '/hosted/tmp' };
  requireLiblpRunner(env, 'linux');
  for (const [key, value] of [['GITHUB_ACTIONS', 'false'], ['RUNNER_ENVIRONMENT', 'self-hosted'],
    ['GITHUB_REPOSITORY', 'other/repo'], ['GITHUB_WORKSPACE', '/other'], ['GITHUB_SHA', 'abc']]) {
    assert.throws(() => requireLiblpRunner({ ...env, [key]: value }, 'linux'));
  }
  assert.throws(() => requireLiblpRunner(env, 'android'));
  const targets = ['logical-liblp-audit-input', 'logical-liblp-audit-reports', 'logical-liblp-audit-evidence'];
  const before = targets.map(name => fs.existsSync(path.join(project, name)));
  for (const command of ['prepare', 'audit']) {
    const result = spawnSync(process.execPath, [path.join(project, 'scripts/logical-liblp-audit.mjs'), command], {
      encoding: 'utf8', env: { ...process.env, GITHUB_ACTIONS: 'false', GH_TOKEN: '' }, timeout: 10000 });
    assert.equal(result.status, 1); assert.match(result.stderr, /GitHub-hosted Linux/);
  }
  assert.deepEqual(targets.map(name => fs.existsSync(path.join(project, name))), before);
});
