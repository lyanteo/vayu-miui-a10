import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { execFileSync } from 'node:child_process';
import { pipeline } from 'node:stream/promises';
import { createBrotliCompress, createBrotliDecompress, constants } from 'node:zlib';
import { createHash } from 'node:crypto';
import { fileHash } from './cache.mjs';
import { bootHeader } from './layout-audit.mjs';

const LOGICAL = ['system', 'vendor', 'product', 'odm', 'system_ext'];
const PHYSICAL = ['boot', 'dtbo', 'vbmeta', 'vbmeta_system'];
const CHECKS = ['nativeDependenciesPassed', 'vendorNamespaceExecutionPassed', 'policyCompilationPassed',
  'policyNeverallowPassed', 'vintfCompatibilityPassed', 'bootAdaptationChecked', 'recoveryCompatibilityPassed'];

export function recoveryPlan(plan, assembly) {
  if (plan.schema !== 1 || plan.target !== 'vayu' || plan.status !== 'ready-for-experimental-package'
    || plan.readyToPackage !== true || !Array.isArray(plan.unresolved) || plan.unresolved.length !== 0) {
    throw new Error('Project packaging gate is closed; verified port-plan.json approval is required');
  }
  const recovery = plan.recoveryCompatibility;
  if (recovery?.status !== 'validated-android10-dynamic-partitions'
    || recovery.recoveryBuildIdentified !== true || recovery.android10Validated !== true
    || recovery.dynamicPartitionUpdaterValidated !== true
    || typeof recovery.buildId !== 'string' || !recovery.buildId.trim()
    || !/^[a-f0-9]{64}$/.test(recovery.imageSha256 ?? '')
    || typeof recovery.validationReport !== 'string' || !recovery.validationReport.trim()
    || assembly.recoveryImageSha256 !== recovery.imageSha256) {
    throw new Error('Compatible Android 10 dynamic-partition recovery and matching validation evidence required');
  }
  const layout = plan.partitionLayout;
  if (assembly.schema !== 1 || assembly.target !== 'vayu' || assembly.android !== '10'
    || assembly.experimental !== true || assembly.deviceBootTested !== false) {
    throw new Error('An explicitly experimental Android 10 vayu assembly is required');
  }
  const missing = CHECKS.filter(name => assembly.validation?.[name] !== true);
  if (missing.length) throw new Error(`ROM assembly checks incomplete: ${missing.join(', ')}`);
  const names = [...LOGICAL, ...PHYSICAL];
  if (assembly.images?.length !== names.length || new Set(assembly.images.map(image => image.name)).size !== names.length
    || names.some(name => !assembly.images.some(image => image.name === name))) {
    throw new Error('Exactly the expected vayu OS images are required; hardware firmware is excluded');
  }
  const limits = { boot: layout.bootBytes, dtbo: layout.dtboBytes, vbmeta: layout.vbmetaBytes,
    vbmeta_system: layout.vbmetaSystemBytes };
  let logicalBytes = 0;
  for (const image of assembly.images) {
    if (!Number.isSafeInteger(image.bytes) || image.bytes <= 0 || image.bytes % 4096
      || !/^[a-f0-9]{64}$/.test(image.sha256)) throw new Error(`Invalid image size or checksum: ${image.name}`);
    if (LOGICAL.includes(image.name)) logicalBytes += image.bytes;
    else if (image.bytes > limits[image.name]) throw new Error(`Physical image exceeds partition: ${image.name}`);
  }
  const groupLimit = layout.superBytes - layout.metadataReserveBytes;
  if (layout.dynamic !== true || layout.group !== 'qti_dynamic_partitions' || groupLimit <= 0
    || logicalBytes > groupLimit) throw new Error('Logical images exceed the verified vayu super allocation');
  const dynamic = ['# Generated for vayu; replaces OS logical partitions only', 'remove_all_groups',
    `add_group qti_dynamic_partitions ${groupLimit}`,
    ...LOGICAL.map(name => `add ${name} qti_dynamic_partitions`),
    ...LOGICAL.map(name => `resize ${name} ${assembly.images.find(image => image.name === name).bytes}`)].join('\n') + '\n';
  const script = ['ui_print("MIUI Android 10 for vayu - experimental, device boot untested");',
    'assert(getprop("ro.product.device") == "vayu" || getprop("ro.build.product") == "vayu" || abort("This package requires vayu"));',
    'assert(update_dynamic_partitions(package_extract_file("dynamic_partitions_op_list")));',
    ...LOGICAL.map(name => `assert(block_image_update(map_partition("${name}"), package_extract_file("${name}.transfer.list"), "${name}.new.dat.br", "${name}.patch.dat"));`),
    ...PHYSICAL.map(name => `assert(package_extract_file("${name}.img", "/dev/block/bootdevice/by-name/${name}"));`),
    'ui_print("OS image installation completed. Hardware and device boot remain unverified.");'].join('\n') + '\n';
  return { dynamic, script, logicalBytes, groupLimit };
}

async function main() {
  const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
  const input = path.join(project, 'assembly-input');
  const assembly = JSON.parse(fs.readFileSync(path.join(input, 'assembly-manifest.json')));
  const plan = JSON.parse(fs.readFileSync(path.join(project, 'port-plan.json')));
  const roms = JSON.parse(fs.readFileSync(path.join(project, 'roms.json')));
  for (const role of ['base', 'donor']) {
    if (assembly.source?.[role]?.md5 !== roms.find(rom => rom.role === role).md5) throw new Error('Assembly ROM source differs from roms.json');
  }
  const { dynamic, script, logicalBytes, groupLimit } = recoveryPlan(plan, assembly);
  const updater = path.join(input, 'update-binary');
  if (await fileHash(updater) !== assembly.updaterSha256) throw new Error('Stock vayu updater checksum mismatch');
  const header = fs.readFileSync(updater).subarray(0, 20);
  if (header.length !== 20 || header.subarray(0, 4).toString('hex') !== '7f454c46'
    || header[4] !== 2 || header.readUInt16LE(18) !== 183) throw new Error('The stock ARM64 vayu recovery updater is required');
  const output = path.join(project, 'rom-output');
  fs.mkdirSync(output, { recursive: true });
  const staging = fs.mkdtempSync(path.join(output, 'package-'));
  try {
    const meta = path.join(staging, 'META-INF/com/google/android');
    fs.mkdirSync(meta, { recursive: true });
    fs.copyFileSync(updater, path.join(meta, 'update-binary'));
    fs.chmodSync(path.join(meta, 'update-binary'), 0o755);
    fs.writeFileSync(path.join(meta, 'updater-script'), script);
    fs.writeFileSync(path.join(staging, 'dynamic_partitions_op_list'), dynamic);
    const payloads = [];
    for (const image of assembly.images) {
      if (image.filename !== `${image.name}.img`) throw new Error('Assembly image filenames must match their partitions');
      const filename = path.join(input, image.filename);
      if (!fs.lstatSync(filename).isFile() || fs.statSync(filename).size !== image.bytes
        || await fileHash(filename) !== image.sha256) throw new Error(`Assembly image checksum mismatch: ${image.name}`);
      if (image.name === 'boot' && bootHeader(fs.readFileSync(filename)).headerVersion !== 2) throw new Error('Adapted vayu boot header v2 required');
      if (LOGICAL.includes(image.name)) {
        const blocks = image.bytes / 4096;
        fs.writeFileSync(path.join(staging, `${image.name}.transfer.list`), `4\n${blocks}\n0\n0\nnew 2,0,${blocks}\n`);
        fs.writeFileSync(path.join(staging, `${image.name}.patch.dat`), '');
        const payload = path.join(staging, `${image.name}.new.dat.br`);
        await pipeline(fs.createReadStream(filename), createBrotliCompress({ params: { [constants.BROTLI_PARAM_QUALITY]: 4 } }), fs.createWriteStream(payload));
        const reconstructed = createHash('sha256');
        let decodedBytes = 0;
        await pipeline(fs.createReadStream(payload), createBrotliDecompress(), async stream => {
          for await (const chunk of stream) { reconstructed.update(chunk); decodedBytes += chunk.length; }
        });
        if (decodedBytes !== image.bytes || reconstructed.digest('hex') !== image.sha256) throw new Error(`Compressed OTA payload round-trip failed: ${image.name}`);
        payloads.push({ partition: image.name, compressedBytes: fs.statSync(payload).size, compressedSha256: await fileHash(payload) });
      } else fs.copyFileSync(filename, path.join(staging, image.filename));
    }
    const manifest = { ...assembly, logicalBytes, groupLimit, payloads, readyToFlash: false,
      deviceBootTested: false, packageStatus: 'experimental-device-boot-untested' };
    fs.writeFileSync(path.join(staging, 'rom-manifest.json'), JSON.stringify(manifest, null, 2));
    const zip = path.join(output, 'miui_vayu_android10_experimental.zip');
    if (fs.existsSync(zip)) throw new Error('ROM output already exists; use a fresh build directory');
    execFileSync('zip', ['-q', '-0', '-r', zip, '.'], { cwd: staging, timeout: 15 * 60 * 1000 });
    execFileSync('unzip', ['-tq', zip], { stdio: 'inherit', timeout: 10 * 60 * 1000 });
    fs.writeFileSync(`${zip}.sha256`, `${await fileHash(zip)}  ${path.basename(zip)}\n`);
    fs.writeFileSync(path.join(output, 'rom-manifest.json'), JSON.stringify(manifest, null, 2));
    console.log(`Created experimental ROM ZIP: ${path.basename(zip)}; ${fs.statSync(zip).size} bytes; device boot untested.`);
  } finally { fs.rmSync(staging, { recursive: true, force: true }); }
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  main().catch(error => { console.error(error.stack); process.exitCode = 1; });
}
