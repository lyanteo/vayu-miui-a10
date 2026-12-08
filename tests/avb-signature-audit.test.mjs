import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import { AVB_UNVALIDATED_GATES, requireHostedAvbRunner, parseVbmetaBlob, parseAvbImage, signatureNegativeControls,
  auditChainBindings, validateLayoutSource, verifySignatureBatch } from '../scripts/avb-signature-audit.mjs';

// Presigned synthetic metadata, using the EXISTING public AOSP unit-test key at
// 386fb90492db3bd6bc484a579bcde5b43a2a0292/test/data/testkey_rsa2048.pem.
// Source PEM SHA-256 f1d5765a2bdfb92fb08aee021107c7ac1a7a3f590dafd853771c85375ef0fbd7.
// No private key or signing operation is needed by these tests or the audit.
const fixture = () => Buffer.from(
  'QVZCMAAAAAEAAAAAAAAAAAAAAUAAAAAAAAACQAAAAAEAAAAAAAAAAAAAAAAAAAAgAAAAAAAAACAAAAAAAAABAAAAAAAAAAAAAAAAAAAAAggAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAHAAAAAAAAAABhdmIgc2lnbmF0dXJlIHVuaXQgZml4dHVyZQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAH0znCj+Uc69MI1vx0JyIPAY8HvLIAYhnwc/X9TdB3MmLxEv38U48n4PZOExxW6SFFxalXDllavG1CWQyNJMOIQAaQDqmGu6mZT1cUp4shBlcURthoSwzPmmxvy7G2Fu3diUA+rfvlyUjX9AIInokR8JB7TA3MCiOBUj0jUA/Oppj3G9Tr/HYGfbOIudIpsOkF40bOVPtyiBDPmjLoSSLGR+Dw010j2YQ2BBhiQfDbS6SDMSunpQTrPAfBjQ76hMktQ0zaBEqPHrrNMWfLT6LGNrk0WzbMXM+JZyhsZ8tQpbXXJhvCQvcanMaN6hGFqzRUj8DLx4A0c/WWEizY/6osSAIlYkWCgxN6nEG/TWYx4eggievpjyF7GxNnAEhIY//QAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAIAMnYfXvGVVHdMiSi4A68fv29olOAWGl+9UpAh5WQVFk9Vcr/NjQa+uHgkCoaMmhb89+tC/mx0Pfqq0cfdr4bmEtno2L63+a1+O5zFl+4sYLeSYnVPdeoQpmBdcjYhHu9VKgiZES8NAYQPInC0fMsA2WRsaDRyCFWFZlIICd07wF6dqULa/3j+u0N+Q96Qfp2BTdJ/jRPSwFJ5Jj3iY7NNqo5Hal9XWtaUtF1aajffN4cG/nZGVu3R0y5cC6t5daIfO2SbkYIELV2Az4JrE22LM0SAL3UpwPTG5EIIzZbEf6vWWmzPIgkNy1husWZURiX+SNClp+HLs2yTV+pJPJF2uJlJiZNHvo7U6vF03lTL2a4IZRmmpNvNSZDjI+Wuf+szfQAbr62c1SEUIVGU9XdQ/6yanhAeVafhvPTgTs9QJA1MppRf/jDS8fWocow+xv9Jwq4ZEE0wRfeoXaa688MUNkT9Q0LLJkky7W0+MYK0CaxW/1NRGadsHaqeZ3AXDuUNsGP/snSWmqgRuGiiy9RYVGjNpGDtPvNqUA0RpiKGpHf2Sw6v1c6RkYg8vC8MV4p/liQMlxml5majhUj66lH02PGGLuO0iCfeK9xsy4IiaHxfbEwoOYbvW7I9jPh2rC9FkH+B29ul4tqM9LXgANqTecFgigf72qpdX7hTuKVW0/m3AO5gQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
  'base64');
const hash = bytes => createHash('sha256').update(bytes).digest('hex');

function unsigned() {
  const blob = Buffer.alloc(256);
  blob.write('AVB0');
  blob.writeUInt32BE(1, 4);
  return blob;
}

function footerImage(blob) {
  const footer = Buffer.alloc(64);
  footer.write('AVBf');
  footer.writeUInt32BE(1, 4);
  footer.writeBigUInt64BE(64n, 12);
  footer.writeBigUInt64BE(64n, 20);
  footer.writeBigUInt64BE(BigInt(blob.length), 28);
  return Buffer.concat([Buffer.alloc(64, 7), blob, Buffer.alloc(64), footer]);
}

function withChains(names = ['vbmeta_system']) {
  const original = fixture();
  const key = parseVbmetaBlob(original).publicKey;
  const descriptors = names.map((name, index) => {
    const descriptor = Buffer.alloc(Math.ceil((92 + Buffer.byteLength(name) + key.length) / 8) * 8);
    descriptor.writeBigUInt64BE(4n, 0);
    descriptor.writeBigUInt64BE(BigInt(descriptor.length - 16), 8);
    descriptor.writeUInt32BE(index + 1, 16);
    descriptor.writeUInt32BE(Buffer.byteLength(name), 20);
    descriptor.writeUInt32BE(key.length, 24);
    descriptor.write(name, 92);
    key.copy(descriptor, 92 + Buffer.byteLength(name));
    return descriptor;
  });
  const descriptorBytes = Buffer.concat(descriptors);
  const blob = Buffer.alloc(576 + Math.ceil((key.length + descriptorBytes.length) / 64) * 64);
  original.subarray(0, 576).copy(blob);
  blob.writeBigUInt64BE(BigInt(blob.length - 576), 20);
  blob.writeBigUInt64BE(BigInt(key.length), 96);
  blob.writeBigUInt64BE(BigInt(descriptorBytes.length), 104);
  key.copy(blob, 576);
  descriptorBytes.copy(blob, 576 + key.length);
  return blob; // Structural fixture only; its copied signature is deliberately stale.
}

test('bounded AVB parser locates standalone and footer metadata without claiming verification', () => {
  const blob = fixture();
  assert.equal(hash(blob), '639ddb5c58dcc29988484375de6e42c3427daa734be61f6cf6999ee7a03cb719');
  for (const bytes of [blob, Buffer.concat([blob, Buffer.alloc(4096 - blob.length)]), footerImage(blob)]) {
    const parsed = parseAvbImage(bytes);
    assert.equal(parsed.algorithm, 'SHA256_RSA2048');
    assert.equal(parsed.rollbackIndex, '7');
    assert.equal(parsed.publicKey.length, 520);
    assert.equal(parsed.embeddedKeySignatureVerified, undefined);
    assert.deepEqual(parsed.blob, blob);
  }
  assert.equal(parseAvbImage(footerImage(blob)).vbmetaOffset, 64);
  const none = parseAvbImage(footerImage(unsigned()));
  assert.equal(none.signed, false);
  assert.equal(none.algorithm, 'NONE');
  assert.deepEqual(signatureNegativeControls(none), []);
  assert.ok(Object.values(AVB_UNVALIDATED_GATES).every(value => value === false));
  assert.ok(Object.isFrozen(AVB_UNVALIDATED_GATES));
});

test('AVB header rejects unsafe, truncated, overlapping, mis-sized and unsupported metadata', () => {
  const reject = (edit, pattern) => {
    const bytes = fixture();
    edit(bytes);
    assert.throws(() => parseVbmetaBlob(bytes), pattern);
  };
  for (const offset of [12, 20, 32, 40, 48, 56, 64, 72, 80, 88, 96, 104]) {
    reject(bytes => bytes.writeBigUInt64BE((1n << 64n) - 1n, offset), /Unsafe AVB integer/);
  }
  for (const offset of [32, 48]) reject(bytes => bytes.writeBigUInt64BE(320n, offset), /Out-of-range/);
  for (const offset of [64, 80, 96]) reject(bytes => bytes.writeBigUInt64BE(577n, offset), /Out-of-range/);
  reject(bytes => bytes.writeBigUInt64BE(0n, 48), /Overlapping/);
  reject(bytes => bytes.writeBigUInt64BE(64n, 88), /Overlapping/);
  reject(bytes => bytes.writeBigUInt64BE(319n, 12), /block sizes/);
  reject(bytes => bytes.writeBigUInt64BE(31n, 40), /authentication sizes/);
  reject(bytes => bytes.writeUInt32BE(0, 28), /authentication sizes/);
  reject(bytes => bytes.writeUInt32BE(7, 28), /Unsupported AVB signature algorithm/);
  reject(bytes => bytes.writeUInt32BE(2, 4), /Unsupported AVB version/);
  reject(bytes => bytes.writeUInt32BE(3, 8), /Unsupported AVB version/);
  reject(bytes => { bytes[176] = 1; }, /reserved header/);
  reject(bytes => { bytes[175] = 1; }, /reserved header/);
  reject(bytes => { bytes[0] |= 0x80; }, /AVB0 header/);
  reject(bytes => bytes.writeUInt32BE(4096, 576), /public-key size/);
  assert.throws(() => parseVbmetaBlob(fixture().subarray(0, 100)), /header required/);
  assert.throws(() => parseVbmetaBlob(fixture().subarray(0, 1151)), /truncated/);
});

test('AVB footer bounds cannot overlap payload or escape the image', () => {
  for (const [offset, value] of [[12, 65n], [20, 10000n], [28, 10000n], [20, (1n << 64n) - 1n]]) {
    const bytes = footerImage(fixture());
    bytes.writeBigUInt64BE(value, bytes.length - 64 + offset);
    assert.throws(() => parseAvbImage(bytes), /extent|Out-of-range|Unsafe/);
  }
  const truncatedSize = footerImage(fixture());
  truncatedSize.writeBigUInt64BE(1151n, truncatedSize.length - 64 + 28);
  assert.throws(() => parseAvbImage(truncatedSize), /truncated/);
  const reserved = footerImage(fixture());
  reserved[reserved.length - 1] = 1;
  assert.throws(() => parseAvbImage(reserved), /footer/);
  assert.throws(() => parseAvbImage(Buffer.concat([fixture(), Buffer.from([1])])), /after standalone/);
  assert.throws(() => parseAvbImage(Buffer.alloc(4096)), /header or footer/);
  const highBitMagic = footerImage(fixture());
  highBitMagic[highBitMagic.length - 64] |= 0x80;
  assert.throws(() => parseAvbImage(highBitMagic), /header or footer/);
});

test('chain parser bounds all variable lengths, names, rollback locations and padding', () => {
  const valid = withChains();
  const parsed = parseVbmetaBlob(valid);
  assert.equal(parsed.chains[0].partition, 'vbmeta_system');
  assert.equal(parsed.chains[0].rollbackIndexLocation, 1);
  assert.deepEqual(parsed.chains[0].publicKey, parseVbmetaBlob(fixture()).publicKey);
  const descriptorOffset = 576 + 520;
  for (const edit of [
    bytes => bytes.writeBigUInt64BE(100000n, descriptorOffset + 8),
    bytes => bytes.writeUInt32BE(100000, descriptorOffset + 20),
    bytes => bytes.writeUInt32BE(100000, descriptorOffset + 24),
    bytes => bytes.writeUInt32BE(0, descriptorOffset + 16),
    bytes => { bytes[descriptorOffset + 28] = 1; },
    bytes => { bytes[descriptorOffset + 92] = '/'.charCodeAt(0); },
    bytes => bytes.writeBigUInt64BE(521n, 96),
    bytes => bytes.writeBigUInt64BE(BigInt(valid.length), 104),
  ]) {
    const bytes = Buffer.from(valid);
    edit(bytes);
    assert.throws(() => parseVbmetaBlob(bytes), /descriptor|chain|Out-of-range/i);
  }
  assert.throws(() => parseVbmetaBlob(withChains(['system', 'system'])), /duplicate/);
});

test('signature controls preserve original bytes and force distinct digest, RSA and bounds failures', () => {
  const bytes = fixture();
  const parsed = parseVbmetaBlob(bytes);
  const controls = signatureNegativeControls(parsed);
  assert.equal(controls.length, 5);
  assert.deepEqual(bytes, fixture());
  const keyControl = parseVbmetaBlob(controls.find(item => item.name === 'corrupted-key-with-recomputed-digest').blob);
  assert.notDeepEqual(keyControl.publicKey, parsed.publicKey);
  const digest = createHash('sha256').update(keyControl.blob.subarray(0, 256))
    .update(keyControl.blob.subarray(keyControl.auxiliaryOffset)).digest();
  assert.deepEqual(digest, keyControl.blob.subarray(256, 288));
  assert.throws(() => parseVbmetaBlob(controls.find(item => item.name === 'out-of-range-signature-offset').blob), /Out-of-range/);
});

test('chain binding compares every key byte and requires both reference signature results', () => {
  const parent = { name: 'vbmeta', parsed: parseVbmetaBlob(withChains()) };
  const child = { name: 'vbmeta_system', parsed: parseVbmetaBlob(fixture()) };
  const verified = new Map([['vbmeta', { embeddedKeySignatureVerified: true }],
    ['vbmeta_system', { embeddedKeySignatureVerified: true }]]);
  const [bound] = auditChainBindings([parent, child], verified);
  assert.equal(bound.status, 'bytes-bound-by-parent-and-child-signatures');
  assert.equal(bound.keyBytesMatched, true);
  assert.equal(bound.negativeControls.corruptedChildKeyRejected, true);
  assert.equal(bound.negativeControls.corruptedDescriptorKeyRejected, true);
  assert.equal(bound.trustedBootChainValidated, false);
  assert.equal(bound.deviceRollbackStateChecked, false);
  assert.ok(!JSON.stringify(bound).includes('"publicKey":'));
  assert.equal(auditChainBindings([parent], verified)[0].status, 'child-outside-selected-images');
  verified.set('vbmeta', { embeddedKeySignatureVerified: false });
  assert.equal(auditChainBindings([parent, child], verified)[0].status, 'signature-unverified');
  // Even an identical RSA modulus cannot substitute a different key encoding (RR bytes).
  child.parsed.publicKey[519] ^= 1;
  assert.equal(auditChainBindings([parent, child], verified)[0].status, 'key-mismatch');
});

test('layout identity binds selected ROM fields, ZIP SHA-256, source run and exact image subset', () => {
  const rom = { role: 'base', device: 'vayu', android: '11', version: 'selected', filename: 'selected.zip', md5: 'a'.repeat(32) };
  const checksum = { md5: rom.md5, sha256: 'b'.repeat(64) };
  const previous = { source: { ...rom }, checksum: { ...checksum }, originalCacheUnchanged: true,
    images: ['boot.img', 'firmware-update/dtbo.img', 'firmware-update/vbmeta.img', 'firmware-update/vbmeta_system.img']
      .map(member => ({ member, name: member.split('/').at(-1).replace('.img', ''), bytes: 4096, sha256: 'c'.repeat(64) })) };
  const layout = { schema: 1, run: '123', results: [previous] };
  assert.equal(validateLayoutSource(layout, rom, checksum, '123'), previous);
  assert.throws(() => validateLayoutSource(layout, rom, checksum, '124'), /Layout run/);
  assert.throws(() => validateLayoutSource(layout, { ...rom, version: 'other' }, checksum, '123'), /identity/);
  assert.throws(() => validateLayoutSource(layout, rom, { ...checksum, sha256: 'd'.repeat(64) }, '123'), /checksum/);
  assert.throws(() => validateLayoutSource({ ...layout, results: [previous, previous] }, rom, checksum, '123'), /source selection/);
  const duplicate = structuredClone(layout);
  duplicate.results[0].images[0] = duplicate.results[0].images[1];
  assert.throws(() => validateLayoutSource(duplicate, rom, checksum, '123'), /inventory/);
});

test('probe refuses an unpinned implementation before invoking Python', () => {
  assert.throws(() => verifySignatureBatch([], fileURLToPath(import.meta.url)), /Pinned AOSP avbtool checksum/);
});

test('large AVB audit rejects local, phone and self-hosted execution', () => {
  const hosted = { GITHUB_ACTIONS: 'true', RUNNER_ENVIRONMENT: 'github-hosted' };
  assert.doesNotThrow(() => requireHostedAvbRunner(hosted, 'linux'));
  assert.throws(() => requireHostedAvbRunner({}, 'linux'), /GitHub-hosted Linux/);
  assert.throws(() => requireHostedAvbRunner(hosted, 'android'), /GitHub-hosted Linux/);
  assert.throws(() => requireHostedAvbRunner({ ...hosted, RUNNER_ENVIRONMENT: 'self-hosted' }, 'linux'), /GitHub-hosted Linux/);
  assert.throws(() => requireHostedAvbRunner({ GITHUB_ACTIONS: 'true' }, 'linux'), /GitHub-hosted Linux/);
});

const toolPath = process.env.AVB_SIGNATURE_TOOL_PATH;
test('pinned AOSP/OpenSSL verifies presigned fixture, rejects every corruption and never verifies NONE', {
  skip: !toolPath && process.env.AVB_SIGNATURE_REQUIRE_PROBE !== 'true' ? 'Set AVB_SIGNATURE_TOOL_PATH to checksum-pinned avbtool.py; required by signature workflow' : false,
}, () => {
  assert.ok(toolPath, 'AVB_SIGNATURE_TOOL_PATH is required by the signature workflow');
  const controls = signatureNegativeControls(parseVbmetaBlob(fixture()));
  const results = verifySignatureBatch([{ id: 'baseline', blob: fixture() },
    ...controls.map(item => ({ id: item.name, blob: item.blob })), { id: 'none', blob: unsigned() }],
  toolPath, process.env.AVB_SIGNATURE_PYTHON ?? 'python3');
  assert.equal(results[0].embeddedKeySignatureVerified, true);
  assert.equal(results[0].referenceVerifierCalled, true);
  assert.ok(results.slice(1).every(item => item.embeddedKeySignatureVerified === false));
  assert.deepEqual(results.map(item => item.status), ['embedded-key-signature-valid', 'digest-mismatch', 'digest-mismatch',
    'signature-mismatch', 'signature-mismatch', 'invalid-metadata', 'unsigned-NONE']);
  assert.equal(results[4].digestMatches, true);
  assert.equal(results[5].referenceVerifierCalled, false);
  assert.equal(results[6].referenceVerifierCalled, false);
});
