import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import { INTEGRITY_IMAGES, INTEGRITY_ZIP_GATES, ZIP_PROGRAM, archiveMembers,
  validateIntegrityArchiveInput, requireIntegrityZipRunner } from '../scripts/build-integrity-zip.mjs';

const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const sourceCommit = 'a'.repeat(40);
function fixture() {
  const payloadNames = INTEGRITY_IMAGES.filter(name => !name.startsWith('vbmeta'));
  const report = { schema: 1, run: '1234', mode: 'complete', status: 'complete-selected-candidate-integrity-chain-verified-offline',
    ...INTEGRITY_ZIP_GATES, currentPhoneSelinuxChanged: false, completeChainScope: true,
    logicalHashtreesVerified: true, missingLogicalImages: [], avbDisableFlagsUsed: false, fecGenerated: false,
    sourceFilesUnchanged: true, temporaryPrivateKeysRemoved: true, temporaryPrivateKeysPublished: false,
    wrongExpectedRootKeyRejected: true, customSigningScope: 'offline-integrity-only-no-device-trust',
    images: INTEGRITY_IMAGES.map(name => ({ name, bytes: 4096, sha256: 'b'.repeat(64), publicKeySha256: 'c'.repeat(64),
      vbmetaSha256: 'd'.repeat(64), flags: 0, aospPayloadOrHashtreeVerified: true,
      signingKey: ['system', 'system_ext', 'product', 'vbmeta_system'].includes(name) ? 'child' : 'root' })),
    signatures: INTEGRITY_IMAGES.map(name => ({ name, embeddedKeySignatureVerified: true,
      negativeControls: Array.from({ length: 5 }, (_, i) => ({ name: `control${i}`, rejected: true })) })),
    payloadControls: payloadNames.map(name => ({ name, payloadCorruptionRejected: true, restoredAndReverified: true,
      hashtreeCorruptionRejected: ['boot', 'dtbo'].includes(name) ? null : true })),
    preservedPayloads: payloadNames.map(name => ({ name, bytes: 2048, sha256: 'f'.repeat(64), payloadPrefixByteIdentical: true,
      filesystemMounted: false, fecGenerated: false, entireFilesystemBytesPreserved: !['boot', 'dtbo'].includes(name) })),
    chainKeyBindings: [{ from: 'vbmeta', to: 'vbmeta_system', rollbackIndexLocation: 2,
      status: 'bytes-bound-by-parent-and-child-signatures', keyBytesMatched: true, parentSignatureVerified: true, childSignatureVerified: true,
      negativeControls: { corruptedDescriptorKeyRejected: true, corruptedChildKeyRejected: true } }],
    sourceIntegrity: [{ input: 'source.img', sha256: 'e'.repeat(64), unchanged: true }] };
  return report;
}
function input(report = fixture()) {
  const bytes = Buffer.from(JSON.stringify(report));
  return { reportBytes: bytes, manifestBytes: Buffer.from(bytes), expectedHash: hash(bytes), expectedRun: '1234', expectedCommit: sourceCommit,
    provenance: { id: '1234', headSha: sourceCommit, conclusion: 'success', path: '.github/workflows/avb-candidate.yml', repository: 'lyanteo/vayu-miui-a10' } };
}

test('only the exact complete nine-image result with paired manifest and successful source provenance can be archived', () => {
  assert.equal(validateIntegrityArchiveInput(input()).images.length, 9);
  for (const change of [
    x => { x.manifestBytes = Buffer.from('{}'); }, x => { x.expectedHash = '0'.repeat(64); },
    x => { x.expectedRun = '5678'; }, x => { x.provenance.path = '.github/workflows/boot-candidate.yml'; },
    x => { x.provenance.headSha = 'f'.repeat(40); }, x => { x.provenance.repository = 'other/repo'; },
    x => { x.provenance.conclusion = 'failure'; },
  ]) { const x = input(); change(x); assert.throws(() => validateIntegrityArchiveInput(x)); }
});

test('partial scope, open readiness gates, stale keys and incomplete integrity controls are rejected even with self-consistent report hashes', () => {
  for (const change of [
    r => { r.mode = 'boot-only'; }, r => { r.images.pop(); }, r => { r.images[1] = r.images[0]; },
    r => { r.images[0].flags = 2; }, r => { r.images[0].signingKey = 'child'; },
    r => { r.readyToPackage = true; }, r => { r.deviceBootTested = true; },
    r => { r.temporaryPrivateKeysRemoved = false; }, r => { r.temporaryPrivateKeysPublished = true; },
    r => { r.sourceFilesUnchanged = false; }, r => { r.sourceIntegrity[0].unchanged = false; },
    r => { r.missingLogicalImages = ['system_ext']; }, r => { r.signatures[0].negativeControls.pop(); },
    r => { r.signatures[0].negativeControls[1] = r.signatures[0].negativeControls[0]; },
    r => { r.payloadControls[0].restoredAndReverified = false; },
    r => { r.preservedPayloads[0].payloadPrefixByteIdentical = false; },
    r => { r.chainKeyBindings[0].negativeControls.corruptedChildKeyRejected = false; },
  ]) { const r = fixture(); change(r); assert.throws(() => validateIntegrityArchiveInput(input(r))); }
});

test('archive member names are fixed to nine images and four review texts without installer, firmware or private material', () => {
  const text = Object.fromEntries(['avb-candidate-manifest.json', 'archive-manifest.json', 'README-DO-NOT-FLASH.txt', 'SHA256SUMS'].map(name => [name, Buffer.from(name)]));
  const members = archiveMembers(fixture().images, text);
  assert.equal(members.length, 13);
  assert.deepEqual(members.slice(0, 9).map(item => item.name), INTEGRITY_IMAGES.map(name => `${name}.img`));
  assert.ok(members.every(item => !/\/|\.pem|update-binary|updater-script|firmware|recovery\.img/.test(item.name)));
  assert.throws(() => archiveMembers(fixture().images.slice(1), text));
  assert.throws(() => archiveMembers(fixture().images, {}));
  assert.equal(Object.values(INTEGRITY_ZIP_GATES).every(value => value === false), true);
});

test('archive CLI rejects Android and unapproved contexts before writing any report or archive', () => {
  const env = { GITHUB_ACTIONS: 'true', RUNNER_OS: 'Linux', RUNNER_ENVIRONMENT: 'github-hosted', GITHUB_REPOSITORY: 'lyanteo/vayu-miui-a10',
    GITHUB_RUN_ID: '123', GITHUB_SHA: sourceCommit, GITHUB_WORKSPACE: fileURLToPath(new URL('..', import.meta.url)).replace(/\/$/, ''), RUNNER_TEMP: '/runner/tmp' };
  requireIntegrityZipRunner(env, 'linux');
  for (const change of [{ RUNNER_ENVIRONMENT: 'self-hosted' }, { GITHUB_REPOSITORY: 'other/repo' }, { GITHUB_RUN_ID: '../123' },
    { GITHUB_SHA: 'bad' }, { GITHUB_WORKSPACE: '/other' }]) assert.throws(() => requireIntegrityZipRunner({ ...env, ...change }, 'linux'));
  assert.throws(() => requireIntegrityZipRunner(env, 'android'));
  const names = ['integrity-zip-input', 'integrity-zip-output', 'integrity-zip-reports'];
  const before = names.map(name => fs.existsSync(name));
  const run = spawnSync(process.execPath, ['scripts/build-integrity-zip.mjs'], { env: { ...process.env, GITHUB_ACTIONS: 'false' }, encoding: 'utf8' });
  assert.equal(run.status, 1); assert.match(run.stderr, /GitHub-hosted Linux/);
  assert.deepEqual(names.map(name => fs.existsSync(name)), before);
});

test('actual host ZIP64 writer hashes every tiny synthetic member and rejects an incorrect expected digest', {
  skip: process.env.INTEGRITY_ZIP_REQUIRE_ROUNDTRIP !== 'true' ? 'Actual tiny archive control is required on its hosted workflow' : false,
}, () => {
  requireIntegrityZipRunner();
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'integrity-zip-fixture-'));
  const source = path.join(root, 'source'); fs.mkdirSync(source);
  try {
    const bytes = Buffer.from([0, 255, 13, 10, 0, 1, 2, 3]);
    fs.writeFileSync(path.join(source, 'fixture.img'), bytes);
    const instructions = path.join(root, 'members.json');
    const run = (name, sha256) => {
      fs.writeFileSync(instructions, JSON.stringify([{ name: 'fixture.img', bytes: bytes.length, sha256 }]));
      return spawnSync('python3', ['-I', '-B', '-c', ZIP_PROGRAM, source, path.join(root, `${name}.zip`), instructions, path.join(root, `${name}.json`)], { encoding: 'utf8', timeout: 10000 });
    };
    const valid = run('valid', hash(bytes));
    assert.equal(valid.status, 0, valid.stderr);
    assert.equal(JSON.parse(fs.readFileSync(path.join(root, 'valid.json')))[0].roundTripVerified, true);
    const invalid = run('invalid', '0'.repeat(64));
    assert.notEqual(invalid.status, 0); assert.match(invalid.stderr, /SHA256 round trip differs/);
    assert.deepEqual(fs.readFileSync(path.join(source, 'fixture.img')), bytes);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});
