import * as fs from 'node:fs';
import * as path from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { execFileSync, spawnSync } from 'node:child_process';
import { checkChecksum, extractorKey, readVendorCache, vendorCacheDirectory } from './cache.mjs';
import { files, extractMember } from './native-audit.mjs';

export function policyInputs(platform, vendor, product) {
  const versionFile = path.join(vendor, 'plat_sepolicy_vers.txt');
  const version = fs.readFileSync(versionFile, 'utf8').trim();
  if (!/^\d+\.\d+$/.test(version)) throw new Error('Invalid vendor SELinux mapping version');
  const required = [path.join(platform, 'plat_sepolicy.cil'), path.join(platform, 'mapping', `${version}.cil`),
    path.join(vendor, 'plat_pub_versioned.cil'), path.join(vendor, 'vendor_sepolicy.cil')];
  const optional = [path.join(product, 'product_sepolicy.cil'), path.join(product, 'mapping', `${version}.cil`)]
    .filter(filename => fs.existsSync(filename));
  return { vendorMappingVersion: version, inputs: [...required, ...optional],
    missing: required.filter(filename => !fs.existsSync(filename)),
    availablePlatformMappings: files(path.join(platform, 'mapping')).map(filename => path.basename(filename)).sort() };
}

function copyPolicy(source, target) {
  fs.mkdirSync(target, { recursive: true });
  for (const filename of files(source)) {
    if (!/\.(?:cil|txt|sha256)$/.test(filename) && !path.basename(filename).endsWith('_contexts')) continue;
    const destination = path.join(target, path.relative(source, filename));
    fs.mkdirSync(path.dirname(destination), { recursive: true });
    fs.writeFileSync(destination, fs.readFileSync(filename));
  }
}

async function main() {
  const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
  const reports = path.join(project, 'policy-reports');
  fs.mkdirSync(reports, { recursive: true });
  const roms = JSON.parse(fs.readFileSync(path.join(project, 'roms.json')));
  const work = fs.mkdtempSync(path.join(tmpdir(), 'vayu-policy-'));
  const mounts = [];
  function mount(image, name) {
    const directory = path.join(work, name);
    fs.mkdirSync(directory);
    execFileSync('mount', ['-t', 'ext4', '-o', 'ro,noload,loop', image, directory]);
    mounts.push(directory);
    return directory;
  }
  function unmount(directory) {
    execFileSync('umount', [directory]);
    mounts.splice(mounts.indexOf(directory), 1);
  }
  try {
    const cacheRoot = path.join(project, '.rom-cache');
    const key = extractorKey();
    for (const rom of roms) {
      const cached = await readVendorCache(vendorCacheDirectory(cacheRoot, rom, key), rom, key);
      if (!cached) throw new Error(`Verified vendor cache missing for ${rom.device}`);
      const root = mount(cached.image, `${rom.role}-vendor-mount`);
      copyPolicy(path.join(root, 'etc/selinux'), path.join(work, `${rom.role}-vendor`));
      unmount(root);
    }
    const donor = roms.find(rom => rom.role === 'donor');
    const archive = path.join(cacheRoot, 'roms', `${donor.md5}.zip`);
    await checkChecksum(archive, donor.md5);
    const transfer = execFileSync('unzip', ['-p', archive, 'system.transfer.list'], { encoding: 'utf8' });
    const image = path.join(work, 'system.img');
    await extractMember(archive, 'system.new.dat.br', image, transfer);
    const mounted = mount(image, 'donor-system-mount');
    const root = fs.existsSync(path.join(mounted, 'system/build.prop')) ? path.join(mounted, 'system') : mounted;
    copyPolicy(path.join(root, 'etc/selinux'), path.join(work, 'donor-platform'));
    copyPolicy(path.join(root, 'product/etc/selinux'), path.join(work, 'donor-product'));
    unmount(mounted);
    fs.unlinkSync(image);
    const scenarios = [];
    for (const role of ['donor', 'base']) {
      const selection = policyInputs(path.join(work, 'donor-platform'), path.join(work, `${role}-vendor`),
        path.join(work, 'donor-product'));
      const normalize = filename => path.relative(work, filename);
      let compiled = false;
      let log;
      if (selection.missing.length) {
        log = `Required policy inputs missing: ${selection.missing.map(normalize).join(', ')}\n`;
      } else {
        const result = spawnSync('secilc', ['-m', '-M', 'true', '-G', '-N', '-c', '30',
          '-o', path.join(work, `${role}-compiled-policy`), '-f', '/dev/null', ...selection.inputs],
        { encoding: 'utf8', maxBuffer: 4 * 1024 * 1024, timeout: 120000 });
        if (result.error) throw result.error;
        compiled = result.status === 0;
        log = `${result.stdout ?? ''}${result.stderr ?? ''}`.split(work).join('<policy-input>');
      }
      fs.writeFileSync(path.join(reports, `${role}-compile.txt`), log || 'Policy compilation completed.\n');
      scenarios.push({ vendor: roms.find(rom => rom.role === role).device,
        vendorMappingVersion: selection.vendorMappingVersion,
        availablePlatformMappings: selection.availablePlatformMappings,
        inputs: selection.inputs.map(normalize), missing: selection.missing.map(normalize), compiled,
        interpretation: role === 'donor' ? 'Control: original Android 10 platform and vendor pairing'
          : 'Unmodified Android 11 vendor policy with Android 10 platform; excludes vayu ODM/system_ext/product additions' });
    }
    fs.writeFileSync(path.join(reports, 'policy-compatibility.json'), JSON.stringify({
      source: roms, compiler: 'Ubuntu secilc, policy version 30, Android 10 init compile flags',
      kernelPolicyLoaded: false, deviceModified: false, scenarios,
    }, null, 2));
    const summary = '# Android 10 platform / vendor SELinux inspection\n\n'
      + scenarios.map(item => `- ${item.vendor}: vendor mapping ${item.vendorMappingVersion}; compilation ${item.compiled ? 'passed' : 'not passed'}; missing inputs: ${item.missing.join(', ') || 'none'}.`).join('\n')
      + '\n\nThe original donor pairing is the control. Host compilation checks source policy assembly only; it does not validate runtime labels, kernel permissions or hardware operation. No policy was loaded on the phone and no image was modified.\n';
    fs.writeFileSync(path.join(reports, 'summary.md'), summary);
    console.log(summary);
    if (!scenarios[0].compiled) throw new Error('Original donor policy control failed; inspect the compiler log before using the comparison');
  } finally {
    for (const directory of [...mounts].reverse()) {
      try { unmount(directory); }
      catch { console.error(`Unmount failed: ${directory}`); }
    }
    if (!mounts.length) fs.rmSync(work, { recursive: true, force: true });
  }
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  main().catch(error => { console.error(error.stack); process.exitCode = 1; });
}
