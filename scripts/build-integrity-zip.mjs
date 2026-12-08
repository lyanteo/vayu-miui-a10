import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { fileHash } from './cache.mjs';
import { requireAvbCandidateRunner, confinedAvbInput } from './build-avb-candidate.mjs';

const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const digest = value => createHash('sha256').update(value).digest('hex');
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const hashPattern = /^[a-f0-9]{64}$/;
export const INTEGRITY_IMAGES = Object.freeze(['boot', 'dtbo', 'system', 'system_ext', 'product', 'vendor', 'odm', 'vbmeta', 'vbmeta_system']);
export const INTEGRITY_ZIP_GATES = Object.freeze({ installable: false, installerIncluded: false,
  completeRomAssembled: false, readyToPackage: false, readyToFlash: false, deviceBootTested: false,
  phonePartitionsWritten: false, romInitExecuted: false, updaterExecuted: false,
  trustedBootChainValidated: false, deviceRollbackStateChecked: false, avbReady: false,
  fullRomNamespaceValidated: false, frameworkHalTested: false, selinuxPolicyValidated: false,
  permissiveBootValidated: false, unencryptedDataBootValidated: false, liblpGeometryValidated: false });
const avbClosed = ['trustedBootChainValidated', 'deviceRollbackStateChecked', 'avbReady',
  'readyToPackage', 'readyToFlash', 'deviceBootTested', 'phonePartitionsWritten', 'completeRomAssembled',
  'installerIncluded', 'romInitExecuted', 'updaterExecuted', 'currentPhoneSelinuxChanged'];

export function requireIntegrityZipRunner(env = process.env, platform = process.platform) {
  requireAvbCandidateRunner(env, platform);
  if (env.GITHUB_WORKSPACE !== project || !/^[a-f0-9]{40}$/.test(env.GITHUB_SHA ?? '')
    || !path.isAbsolute(env.RUNNER_TEMP ?? '')) throw new Error('Exact hosted workspace, commit and scratch required');
}

export function validateIntegrityArchiveInput({ reportBytes, manifestBytes, provenance, expectedRun, expectedCommit, expectedHash }) {
  if (!Buffer.isBuffer(reportBytes) || reportBytes.length > 2 * 1024 ** 2 || !Buffer.isBuffer(manifestBytes)
    || !reportBytes.equals(manifestBytes) || !hashPattern.test(expectedHash ?? '') || digest(reportBytes) !== expectedHash
    || !/^\d+$/.test(expectedRun ?? '') || !/^[a-f0-9]{40}$/.test(expectedCommit ?? '')) throw new Error('Exact pinned AVB report and byte-identical manifest required');
  if (provenance?.id !== expectedRun || provenance.headSha !== expectedCommit || provenance.conclusion !== 'success'
    || provenance.path !== '.github/workflows/avb-candidate.yml' || provenance.repository !== 'lyanteo/vayu-miui-a10') throw new Error('Successful exact complete-AVB workflow provenance required');
  const report = JSON.parse(reportBytes);
  if (report.schema !== 1 || report.run !== expectedRun || report.mode !== 'complete'
    || report.status !== 'complete-selected-candidate-integrity-chain-verified-offline'
    || report.completeChainScope !== true || report.logicalHashtreesVerified !== true
    || !Array.isArray(report.missingLogicalImages) || report.missingLogicalImages.length
    || report.avbDisableFlagsUsed !== false || report.fecGenerated !== false
    || report.sourceFilesUnchanged !== true || report.temporaryPrivateKeysRemoved !== true
    || report.temporaryPrivateKeysPublished !== false || report.wrongExpectedRootKeyRejected !== true
    || avbClosed.some(key => report[key] !== false)
    || report.customSigningScope !== 'offline-integrity-only-no-device-trust') throw new Error('Complete offline integrity result with all ROM readiness gates closed required');
  const exactNames = (items, names) => Array.isArray(items) && items.length === names.length
    && same(items.map(item => item.name).sort(), [...names].sort());
  if (!exactNames(report.images, INTEGRITY_IMAGES) || report.images.some(item => !Number.isSafeInteger(item.bytes)
    || item.bytes <= 0 || item.bytes % 4096 || !hashPattern.test(item.sha256 ?? '')
    || !hashPattern.test(item.publicKeySha256 ?? '') || !hashPattern.test(item.vbmetaSha256 ?? '')
    || item.flags !== 0 || item.aospPayloadOrHashtreeVerified !== true
    || item.signingKey !== (['system', 'system_ext', 'product', 'vbmeta_system'].includes(item.name) ? 'child' : 'root'))) throw new Error('All nine exact signed image identities required');
  if (!exactNames(report.signatures, INTEGRITY_IMAGES) || report.signatures.some(item => item.embeddedKeySignatureVerified !== true
    || item.negativeControls?.length !== 5 || new Set(item.negativeControls.map(control => control.name)).size !== 5
    || item.negativeControls.some(control => control.rejected !== true))) throw new Error('Every image signature and five corruption controls required');
  const payloadNames = INTEGRITY_IMAGES.filter(name => !name.startsWith('vbmeta'));
  if (!exactNames(report.payloadControls, payloadNames) || report.payloadControls.some(item => item.payloadCorruptionRejected !== true
    || item.restoredAndReverified !== true || item.hashtreeCorruptionRejected !== (!['boot', 'dtbo'].includes(item.name) ? true : null))
    || !exactNames(report.preservedPayloads, payloadNames) || report.preservedPayloads.some(item => item.payloadPrefixByteIdentical !== true
      || !Number.isSafeInteger(item.bytes) || item.bytes <= 0 || !hashPattern.test(item.sha256 ?? '')
      || item.filesystemMounted !== false || item.fecGenerated !== false
      || item.entireFilesystemBytesPreserved !== !['boot', 'dtbo'].includes(item.name))) throw new Error('Seven preserved payloads with exact corruption and restoration controls required');
  const chain = report.chainKeyBindings;
  if (!Array.isArray(chain) || chain.length !== 1 || chain[0].from !== 'vbmeta' || chain[0].to !== 'vbmeta_system'
    || chain[0].rollbackIndexLocation !== 2 || chain[0].status !== 'bytes-bound-by-parent-and-child-signatures'
    || ['keyBytesMatched', 'parentSignatureVerified', 'childSignatureVerified'].some(key => chain[0][key] !== true)
    || chain[0].negativeControls?.corruptedDescriptorKeyRejected !== true
    || chain[0].negativeControls?.corruptedChildKeyRejected !== true
    || !Array.isArray(report.sourceIntegrity) || !report.sourceIntegrity.length
    || report.sourceIntegrity.some(item => item.unchanged !== true || !hashPattern.test(item.sha256 ?? ''))) throw new Error('Signed root/child binding and unchanged complete source evidence required');
  return report;
}

// The runner alone executes this program, using ordinary independent files.
// Fixed ZIP timestamps and stored bytes make member encoding deterministic.
// Every archive member is read back and hashed; CRC alone is not accepted.
export const ZIP_PROGRAM = String.raw`
import hashlib, json, os, stat, sys, zipfile
source, output, instructions, result_file = sys.argv[1:]
with open(instructions, encoding='utf-8') as stream:
    records = json.load(stream)
def digest(stream):
    h = hashlib.sha256()
    count = 0
    while True:
        chunk = stream.read(1024 * 1024)
        if not chunk: break
        count += len(chunk)
        h.update(chunk)
    return count, h.hexdigest()
with zipfile.ZipFile(output, 'x', compression=zipfile.ZIP_STORED, allowZip64=True) as archive:
    for item in records:
        filename = os.path.join(source, item['name'])
        info = os.lstat(filename)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size != item['bytes']:
            raise RuntimeError('Independent exact regular source member required')
        entry = zipfile.ZipInfo(item['name'], date_time=(1980, 1, 1, 0, 0, 0))
        entry.compress_type = zipfile.ZIP_STORED
        entry.create_system = 3
        entry.external_attr = (stat.S_IFREG | 0o444) << 16
        with open(filename, 'rb') as source_stream, archive.open(entry, 'w', force_zip64=True) as target:
            while True:
                chunk = source_stream.read(1024 * 1024)
                if not chunk: break
                target.write(chunk)
checked = []
with zipfile.ZipFile(output, 'r', allowZip64=True) as archive:
    if archive.namelist() != [item['name'] for item in records]:
        raise RuntimeError('Archive member set or order differs')
    for item, info in zip(records, archive.infolist()):
        if info.file_size != item['bytes'] or info.compress_type != zipfile.ZIP_STORED:
            raise RuntimeError('Archive size or storage encoding differs')
        with archive.open(info, 'r') as stream:
            count, sha = digest(stream)
        if count != item['bytes'] or sha != item['sha256']:
            raise RuntimeError('Archive SHA256 round trip differs')
        checked.append(dict(item, roundTripVerified=True))
with open(result_file, 'x', encoding='utf-8') as stream:
    json.dump(checked, stream)
`;

export function archiveMembers(images, texts) {
  const records = INTEGRITY_IMAGES.map(name => {
    const item = images.find(image => image.name === name);
    if (!item || !hashPattern.test(item.sha256 ?? '') || !Number.isSafeInteger(item.bytes) || item.bytes <= 0) throw new Error('All nine measured image records required');
    return { name: `${name}.img`, bytes: item.bytes, sha256: item.sha256 };
  });
  for (const name of ['avb-candidate-manifest.json', 'archive-manifest.json', 'README-DO-NOT-FLASH.txt', 'SHA256SUMS']) {
    if (!Buffer.isBuffer(texts[name])) throw new Error('Exact bounded archive text member required');
    records.push({ name, bytes: texts[name].length, sha256: digest(texts[name]) });
  }
  return records;
}

export async function main() {
  requireIntegrityZipRunner(); // Before any write, archive read or subprocess.
  const input = path.join(project, 'integrity-zip-input');
  const output = path.join(project, 'integrity-zip-output');
  const reports = path.join(project, 'integrity-zip-reports');
  fs.mkdirSync(reports);
  const originals = new Map();
  let work, archive, failure, result;
  try {
    const reportFile = confinedAvbInput(input, 'avb-candidate.json');
    const manifestFile = confinedAvbInput(input, 'avb-candidate-manifest.json');
    const provenanceFile = confinedAvbInput(input, 'workflow-provenance.json');
    for (const filename of [reportFile, manifestFile, provenanceFile]) {
      if (fs.statSync(filename).size > 2 * 1024 ** 2) throw new Error('Small bounded source metadata required');
      originals.set(filename, await fileHash(filename));
    }
    const reportBytes = fs.readFileSync(reportFile);
    const provenance = JSON.parse(fs.readFileSync(provenanceFile));
    const source = validateIntegrityArchiveInput({ reportBytes, manifestBytes: fs.readFileSync(manifestFile), provenance,
      expectedRun: process.env.AVB_SOURCE_RUN, expectedCommit: process.env.AVB_SOURCE_COMMIT, expectedHash: process.env.AVB_SOURCE_REPORT_SHA256 });
    const plan = JSON.parse(fs.readFileSync(path.join(project, 'port-plan.json')));
    if (plan.readyToPackage !== false || plan.readyToFlash !== false || plan.deviceBootTested !== false
      || plan.target !== 'vayu' || !Array.isArray(plan.unresolved) || !plan.unresolved.length) throw new Error('Actual unresolved port plan with closed readiness gates required');
    for (const image of source.images) {
      const filename = confinedAvbInput(input, `${image.name}.img`);
      originals.set(filename, image.sha256);
      if (fs.statSync(filename).size !== image.bytes || await fileHash(filename) !== image.sha256) throw new Error(`Exact source image differs: ${image.name}`);
    }
    const total = source.images.reduce((sum, item) => sum + item.bytes, 0);
    const space = fs.statfsSync(project);
    if (space.bavail * space.bsize < total + 64 * 1024 ** 2) throw new Error('Insufficient hosted disk for the stored archive');
    fs.mkdirSync(output);
    work = fs.mkdtempSync(path.join(process.env.RUNNER_TEMP, 'vayu-integrity-zip-'));
    const archiveManifest = { schema: 1, run: process.env.GITHUB_RUN_ID, commit: process.env.GITHUB_SHA,
      target: 'vayu', android: '10', status: 'nine-integrity-image-diagnostic-archive-not-installable',
      ...INTEGRITY_ZIP_GATES, integrityComponentSetComplete: true, sourceRun: process.env.AVB_SOURCE_RUN,
      sourceCommit: process.env.AVB_SOURCE_COMMIT, sourceReportSha256: process.env.AVB_SOURCE_REPORT_SHA256,
      images: source.images, partitionRun: source.partitionRun, partitionReportSha256: source.partitionReportSha256,
      blockers: plan.unresolved, relocationOptionSelected: false,
      scope: 'Nine offline integrity candidates; current adaptations are incomplete and no installer or device boot result is included' };
    const texts = {
      'avb-candidate-manifest.json': reportBytes,
      'archive-manifest.json': Buffer.from(JSON.stringify(archiveManifest, null, 2)),
      'README-DO-NOT-FLASH.txt': Buffer.from('DO NOT FLASH\n\nNine-image diagnostic integrity archive for MIUI Android 10 vayu.\n'
        + 'No installer is included. This archive does not establish a working ROM, device key trust, recovery compatibility or boot.\n'
        + 'The private-runtime relocation remains provisional. Unresolved init, SELinux, VINTF, namespace, liblp and hardware gates remain in archive-manifest.json.\n'
        + 'Temporary experimental signing keys were removed on the source runner; the device has no established trust in them.\n'),
      SHA256SUMS: Buffer.from(INTEGRITY_IMAGES.map(name => `${source.images.find(item => item.name === name).sha256}  ${name}.img`).join('\n') + '\n'),
    };
    // Only small text additions are written next to already downloaded images.
    for (const [name, bytes] of Object.entries(texts)) {
      if (name === 'avb-candidate-manifest.json') continue;
      fs.writeFileSync(path.join(input, name), bytes, { flag: 'wx' });
    }
    const members = archiveMembers(source.images, texts);
    const instructions = path.join(work, 'members.json');
    fs.writeFileSync(instructions, JSON.stringify(members));
    archive = path.join(output, 'miui_vayu_android10_nine_images_DO_NOT_FLASH.zip');
    const verifyFile = path.join(work, 'round-trip.json');
    const run = spawnSync('python3', ['-I', '-B', '-c', ZIP_PROGRAM, input, archive, instructions, verifyFile],
      { encoding: 'utf8', timeout: 30 * 60 * 1000, maxBuffer: 64 * 1024 });
    if (run.error || run.signal || run.status !== 0) throw new Error('Stored ZIP creation or SHA256 member round-trip failed');
    const checked = JSON.parse(fs.readFileSync(verifyFile));
    if (checked.length !== members.length || !same(checked.map(({ roundTripVerified, ...record }) => record), members)
      || checked.some(item => item.roundTripVerified !== true)) throw new Error('Persisted ZIP round-trip evidence differs');
    result = { ...archiveManifest, zipBuilt: true, filename: path.basename(archive),
      bytes: fs.statSync(archive).size, sha256: await fileHash(archive), memberCount: members.length,
      members: checked, everyImageRoundTripVerified: true, wholeSourceImagesUnchanged: false };
  } catch (error) { failure = error; }
  finally {
    const integrity = [];
    for (const [filename, expected] of originals) {
      let sha256 = null;
      try { sha256 = await fileHash(confinedAvbInput(input, path.relative(input, filename))); } catch {}
      integrity.push({ input: path.basename(filename), sha256, unchanged: sha256 === expected });
    }
    if (integrity.length !== 12 || integrity.some(item => !item.unchanged)) failure ??= new Error('Complete metadata and nine source images did not remain unchanged');
    if (work) {
      try { for (const name of ['members.json', 'round-trip.json']) if (fs.existsSync(path.join(work, name))) fs.unlinkSync(path.join(work, name)); fs.rmdirSync(work); }
      catch { failure ??= new Error('Private ZIP scratch cleanup failed'); }
    }
    if (failure && archive && fs.existsSync(archive)) fs.unlinkSync(archive);
    const report = failure ? { schema: 1, status: 'blocked-nine-image-diagnostic-archive', ...INTEGRITY_ZIP_GATES,
      zipBuilt: false, error: failure.message, sourceIntegrity: integrity } : { ...result, sourceIntegrity: integrity, wholeSourceImagesUnchanged: true };
    fs.writeFileSync(path.join(reports, 'integrity-zip.json'), JSON.stringify(report, null, 2));
    fs.writeFileSync(path.join(reports, 'summary.md'), '# Nine-image diagnostic archive — DO NOT FLASH\n\n'
      + (failure ? `Blocked: ${failure.message}.\n\n` : `ZIP ${report.filename}, ${report.bytes} bytes, SHA-256 ${report.sha256}. All nine images survived the archive round trip.\n\n`)
      + 'The complete integrity component set remains non-installable: ROM adaptations, native geometry, recovery and boot are unvalidated. All readiness gates stay false.\n');
    if (process.env.GITHUB_OUTPUT) fs.appendFileSync(process.env.GITHUB_OUTPUT, `zip_built=${!failure}\n`);
  }
  if (failure) throw failure;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  main().catch(error => { console.error(error.message); process.exitCode = 1; });
}
