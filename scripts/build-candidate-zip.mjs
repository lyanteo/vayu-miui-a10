import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash } from 'node:crypto';
import { execFileSync, spawn } from 'node:child_process';
import { fileHash } from './cache.mjs';

const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const images = ['boot', 'system', 'vendor'];
const missing = ['product', 'odm', 'system_ext', 'dtbo', 'vbmeta', 'vbmeta_system'];
const blocked = ['readyToPackage', 'readyToFlash', 'deviceBootTested', 'avbReady', 'phonePartitionsWritten'];
const hash = value => /^[a-f0-9]{64}$/.test(value ?? '');

export function candidateZipPlan(plan, roms, reports, runs) {
  if (plan.schema !== 1 || plan.target !== 'vayu' || plan.readyToPackage !== false || plan.deviceBootTested !== false
    || plan.experimentalProfile?.requestedByUser !== true || plan.experimentalProfile.dataEncryption !== 'disabled'
    || plan.experimentalProfile.selinux !== 'permissive') throw new Error('Blocked experimental vayu project required');
  for (const name of images) {
    const report = reports[name];
    if (!report || report.schema !== 1 || !/^\d+$/.test(runs[name] ?? '') || report.run !== runs[name]
      || blocked.some(key => report[key] !== false)) throw new Error(`Component provenance or closed gates differ: ${name}`);
  }
  for (const role of ['base', 'donor']) {
    const rom = roms.find(item => item.role === role);
    for (const report of [reports.system, reports.vendor]) {
      if (!rom || ['device', 'android', 'version', 'md5'].some(key => report.source?.[role]?.[key] !== rom[key])) {
        throw new Error('Component ROM source pair differs');
      }
    }
  }
  const base = roms.find(item => item.role === 'base');
  if (['device', 'android', 'version', 'md5'].some(key => reports.boot.source?.[key] !== base[key])
    || runs.boot !== plan.bootCandidate?.run || runs.system !== plan.systemAssembly?.run || runs.vendor !== plan.vendorAssembly?.run) {
    throw new Error('Component run differs from reviewed project result');
  }
  const boot = reports.boot;
  if (boot.candidateBootImageBuilt !== true || boot.independentMkbootimg?.bytesMatched !== true
    || boot.boot?.header?.headerVersion !== 2 || boot.cmdlineAppliedToBootImage !== true
    || boot.candidateFstabEncryptionEntries !== 0 || boot.profileRun !== plan.experimentalProfile.run
    || !['kernel', 'dtb'].every(name => boot.components?.some(item => item.name === name && item.stockBytesPreserved === true))) {
    throw new Error('Verified stock-hardware diagnostic boot required');
  }
  if (reports.system.filesystemCheck !== 'passed' || reports.system.originalZipCacheUnchanged !== true
    || reports.system.runtimeBundleRun !== plan.patchedNativeRuntime.bundleRun
    || reports.system.runtimeBundleSha256 !== plan.patchedNativeRuntime.bundleSha256
    || !Number.isSafeInteger(reports.system.runtimeFilesInstalled) || reports.system.runtimeFilesInstalled <= 0
    || reports.system.completeRomAssembled !== false || reports.system.linkerConfig?.configSelectionAndExecutionValidated !== false) {
    throw new Error('Verified private runtime system component required');
  }
  if (reports.vendor.status !== 'combined-vendor-image-assembled-offline' || reports.vendor.filesystemCheck !== 'passed'
    || reports.vendor.originalCacheUnchanged !== true || reports.vendor.overlayFiles !== 7
    || reports.vendor.experimentalProfile?.dataEncryption !== 'disabled-in-vendor-fstab'
    || reports.vendor.experimentalProfile?.existingEncryptedUserdataSupported !== false
    || reports.vendor.avb?.ready !== false || reports.vendor.historicalNeverallow?.modifiedByAssembly !== false) {
    throw new Error('Verified combined unencrypted vendor component required');
  }
  const selected = images.map(name => {
    const image = name === 'boot' ? boot.boot : reports[name].image;
    const expected = plan[name === 'boot' ? 'bootCandidate' : name === 'system' ? 'systemAssembly' : 'vendorAssembly'];
    if (!image || !Number.isSafeInteger(image.bytes) || image.bytes <= 0 || image.bytes % 4096
      || !hash(image.sha256) || image.sha256 !== expected.sha256 || image.bytes !== expected.bytes) {
      throw new Error(`Component image size/hash differs from reviewed result: ${name}`);
    }
    return { name, member: `images/${name}.img`, bytes: image.bytes, sha256: image.sha256, run: runs[name] };
  });
  const layout = plan.partitionLayout;
  const logicalBytes = selected.filter(item => item.name !== 'boot').reduce((sum, item) => sum + item.bytes, 0);
  const groupLimit = layout.superBytes - layout.metadataReserveBytes;
  if (layout.dynamic !== true || layout.group !== 'qti_dynamic_partitions' || !Number.isSafeInteger(groupLimit)
    || groupLimit <= 0 || logicalBytes > groupLimit || selected[0].bytes > layout.bootBytes) throw new Error('Component images exceed device bounds');
  return { schema: 1, target: 'vayu', android: '10', kind: 'diagnostic-rom-components-archive',
    source: reports.system.source, experimentalProfile: { dataEncryption: 'disabled-in-candidate-fstabs', selinux: 'permissive-request-unvalidated' },
    images: selected, missingFinalImages: missing, logicalComponentBytes: logicalBytes, proposedGroupLimitBytes: groupLimit,
    finalPartitionAllocationValidated: false, completeRomAssembled: false, installerIncluded: false,
    recoveryPatched: false, recoveryIncluded: false, firmwareIncluded: false, installable: false,
    namespaceValidated: false, policyAdapted: false, vintfValidated: false, binderDriverIpcTested: false,
    avbReady: false, permissiveBootValidated: false, unencryptedDataBootValidated: false,
    readyToPackage: false, readyToFlash: false, deviceBootTested: false, phonePartitionsWritten: false,
    blockers: [...plan.unresolved],
    limitations: ['This archive groups three diagnostic ROM components. It is not a recovery installation ZIP.',
      'Six final partition images are absent; retaining stock Android 11 product/system_ext is not assumed compatible.',
      'No updater, transfer list, partition operations, recovery or hardware firmware is included.',
      'Existing encrypted phone userdata is not supported as plaintext by these candidate files.'] };
}

export function candidateZipMembers(manifest) {
  if (manifest.kind !== 'diagnostic-rom-components-archive' || manifest.installable !== false || manifest.installerIncluded !== false
    || manifest.readyToPackage !== false || manifest.readyToFlash !== false || manifest.images?.length !== 3
    || images.some(name => manifest.images.filter(item => item.name === name && item.member === `images/${name}.img`).length !== 1)) {
    throw new Error('Only the exact non-installable diagnostic component layout is accepted');
  }
  return ['README.txt', 'rom-manifest.json', ...images.map(name => `images/${name}.img`),
    ...images.map(name => `source-reports/${name}.json`)];
}

async function archivedHash(zip, member) {
  const child = spawn('unzip', ['-p', zip, member], { stdio: ['ignore', 'pipe', 'pipe'] });
  const completion = new Promise((resolve, reject) => {
    child.once('error', reject);
    child.once('close', (code, signal) => code === 0 && !signal ? resolve() : reject(new Error(`ZIP member decoding failed: ${member}`)));
  });
  let errorText = '';
  child.stderr.on('data', bytes => { errorText = (errorText + bytes.toString()).slice(-2048); });
  const digest = createHash('sha256');
  let bytes = 0;
  try {
    for await (const chunk of child.stdout) { digest.update(chunk); bytes += chunk.length; }
    await completion;
  } catch (error) {
    child.kill();
    await completion.catch(() => {});
    throw new Error(`${error.message}: ${errorText}`);
  }
  return { bytes, sha256: digest.digest('hex') };
}

async function main() {
  if (process.platform !== 'linux' || process.env.GITHUB_ACTIONS !== 'true' || process.env.RUNNER_OS !== 'Linux'
    || process.env.GITHUB_REPOSITORY !== 'lyanteo/vayu-miui-a10' || process.env.RUNNER_ENVIRONMENT !== 'github-hosted') {
    throw new Error('Large diagnostic ZIP assembly requires this repository on a GitHub-hosted Linux runner');
  }
  const reportRoot = path.join(project, 'candidate-zip-reports');
  const output = path.join(project, 'candidate-zip-output');
  const input = path.join(project, 'candidate-zip-input');
  const plan = JSON.parse(fs.readFileSync(path.join(project, 'port-plan.json')));
  const roms = JSON.parse(fs.readFileSync(path.join(project, 'roms.json')));
  const runs = Object.fromEntries(images.map(name => [name, process.env[`${name.toUpperCase()}_RUN_ID`]]));
  const reports = Object.fromEntries(images.map(name => [name, JSON.parse(fs.readFileSync(path.join(input, name,
    name === 'boot' ? 'boot-manifest.json' : `${name}-assembly.json`)))]));
  const manifest = candidateZipPlan(plan, roms, reports, runs);
  const members = candidateZipMembers(manifest);
  fs.mkdirSync(output);
  fs.mkdirSync(reportRoot);
  const staging = fs.mkdtempSync(path.join(project, '.candidate-zip-stage-'));
  fs.mkdirSync(path.join(staging, 'images'));
  fs.mkdirSync(path.join(staging, 'source-reports'));
  try {
    for (const image of manifest.images) {
      const source = path.join(input, image.name, `${image.name}.img`);
      const stat = fs.lstatSync(source);
      if (!stat.isFile() || stat.isSymbolicLink() || stat.size !== image.bytes || await fileHash(source) !== image.sha256) {
        throw new Error(`Downloaded component differs from reviewed manifest: ${image.name}`);
      }
      fs.linkSync(source, path.join(staging, image.member));
      fs.writeFileSync(path.join(staging, `source-reports/${image.name}.json`), JSON.stringify(reports[image.name], null, 2));
    }
    const text = JSON.stringify(manifest, null, 2) + '\n';
    fs.writeFileSync(path.join(staging, 'rom-manifest.json'), text);
    fs.writeFileSync(path.join(staging, 'README.txt'), 'MIUI Android 10 vayu — diagnostic candidate components\n\nDO NOT FLASH OR INSTALL.\n\n'
      + manifest.limitations.join('\n') + '\n\nUnresolved requirements:\n' + manifest.blockers.map(item => `- ${item}`).join('\n') + '\n');
    const zip = path.join(output, 'miui_vayu_android10_candidate_DO_NOT_FLASH.zip');
    const space = fs.statfsSync(output);
    if (space.bavail * space.bsize < manifest.images.reduce((sum, item) => sum + item.bytes, 0) + 512 * 1024 * 1024) throw new Error('Insufficient space for diagnostic ZIP');
    execFileSync('zip', ['-q', '-0', '-X', zip, ...members], { cwd: staging, timeout: 900000 });
    const actual = execFileSync('unzip', ['-Z1', zip], { encoding: 'utf8', maxBuffer: 64 * 1024 }).trim().split('\n');
    if (JSON.stringify([...actual].sort()) !== JSON.stringify([...members].sort())) throw new Error('ZIP has unexpected or duplicate entries');
    for (const image of manifest.images) {
      const decoded = await archivedHash(zip, image.member);
      if (decoded.bytes !== image.bytes || decoded.sha256 !== image.sha256) throw new Error(`ZIP image round-trip differs: ${image.name}`);
    }
    const decodedManifest = execFileSync('unzip', ['-p', zip, 'rom-manifest.json'], { encoding: 'utf8', maxBuffer: 1024 * 1024 });
    if (decodedManifest !== text) throw new Error('Archived ROM manifest changed');
    const zipSha256 = await fileHash(zip);
    const result = { ...manifest, run: process.env.GITHUB_RUN_ID, zipBuilt: true,
      archive: { filename: path.basename(zip), bytes: fs.statSync(zip).size, sha256: zipSha256, members, imageRoundTripsVerified: true } };
    fs.writeFileSync(`${zip}.sha256`, `${zipSha256}  ${path.basename(zip)}\n`);
    fs.writeFileSync(path.join(reportRoot, 'candidate-zip.json'), JSON.stringify(result, null, 2));
    fs.writeFileSync(path.join(reportRoot, 'summary.md'), '# Diagnostic MIUI Android 10 candidate ZIP\n\n'
      + `Created ${path.basename(zip)} (${result.archive.bytes} bytes; SHA-256 ${zipSha256}). Boot, system and vendor were bound to their reviewed run/checksum and verified after ZIP round-trip.\n\n`
      + 'This is a non-installable archive of candidate ROM components. The final six partition images, installer, AVB trust and compatibility gates are incomplete. No recovery was patched or included. readyToPackage=false; readyToFlash=false; deviceBootTested=false. No phone partitions were written.\n');
  } finally { fs.rmSync(staging, { recursive: true, force: true }); }
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  main().catch(error => {
    if (process.env.GITHUB_ACTIONS === 'true' && process.platform === 'linux') {
      const root = path.join(project, 'candidate-zip-reports');
      fs.mkdirSync(root, { recursive: true });
      fs.writeFileSync(path.join(root, 'error.txt'), error.stack ?? error.message);
    }
    console.error(error.message);
    process.exitCode = 1;
  });
}
