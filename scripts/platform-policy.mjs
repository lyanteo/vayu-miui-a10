import * as fs from 'node:fs';
import * as path from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { execFileSync, spawnSync } from 'node:child_process';
import { checkChecksum, extractorKey, readVendorCache, vendorCacheDirectory } from './cache.mjs';
import { extractMember, files } from './native-audit.mjs';

async function main() {
  const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
  const reports = path.join(project, 'platform-policy-reports');
  fs.mkdirSync(reports, { recursive: true });
  const roms = JSON.parse(fs.readFileSync(path.join(project, 'roms.json')));
  const work = fs.mkdtempSync(path.join(tmpdir(), 'vayu-platform-policy-'));
  const policy = path.join(work, 'sources');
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
  function copyPolicy(source, target) {
    fs.mkdirSync(target, { recursive: true });
    for (const filename of files(source)) {
      if (!filename.endsWith('.cil') && !filename.endsWith('_contexts') && !filename.endsWith('.txt')) continue;
      const destination = path.join(target, path.relative(source, filename));
      fs.mkdirSync(path.dirname(destination), { recursive: true });
      fs.copyFileSync(filename, destination);
    }
  }
  try {
    const cacheRoot = path.join(project, '.rom-cache');
    const base = roms.find(rom => rom.role === 'base');
    const cached = await readVendorCache(vendorCacheDirectory(cacheRoot, base, extractorKey()), base, extractorKey());
    if (!cached) throw new Error('Verified vayu vendor cache required');
    const vendor = mount(cached.image, 'vayu-vendor');
    copyPolicy(path.join(vendor, 'etc/selinux'), path.join(policy, 'vayu/vendor'));
    unmount(vendor);
    for (const rom of roms) {
      const archive = path.join(cacheRoot, 'roms', `${rom.md5}.zip`);
      await checkChecksum(archive, rom.md5);
      const names = new Set(execFileSync('unzip', ['-Z1', archive], { encoding: 'utf8' }).trim().split(/\r?\n/));
      for (const partition of rom.role === 'base' ? ['system', 'system_ext', 'product', 'odm'] : ['system']) {
        const member = names.has(`${partition}.new.dat.br`) ? `${partition}.new.dat.br` : `${partition}.new.dat`;
        if (!names.has(member) || !names.has(`${partition}.transfer.list`)) throw new Error(`Missing policy partition ${rom.device}/${partition}`);
        const transfer = execFileSync('unzip', ['-p', archive, `${partition}.transfer.list`], { encoding: 'utf8' });
        const image = path.join(work, 'partition.img');
        await extractMember(archive, member, image, transfer);
        const mounted = mount(image, `${rom.role}-${partition}`);
        const root = partition === 'system' && fs.existsSync(path.join(mounted, 'system/build.prop'))
          ? path.join(mounted, 'system') : mounted;
        const role = rom.role === 'base' ? 'vayu' : 'donor';
        copyPolicy(path.join(root, 'etc/selinux'), path.join(policy, role, partition === 'system' ? 'platform' : partition));
        if (rom.role === 'donor') copyPolicy(path.join(root, 'product/etc/selinux'), path.join(policy, 'donor/product'));
        unmount(mounted);
        fs.unlinkSync(image);
      }
    }
    const version = fs.readFileSync(path.join(policy, 'vayu/vendor/plat_sepolicy_vers.txt'), 'utf8').trim();
    if (!/^\d+\.\d+$/.test(version)) throw new Error('Invalid stock vayu policy version');
    const required = ['vayu/platform/plat_sepolicy.cil', `vayu/platform/mapping/${version}.cil`,
      'vayu/vendor/plat_pub_versioned.cil', 'vayu/vendor/vendor_sepolicy.cil'];
    const optional = ['vayu/system_ext/system_ext_sepolicy.cil', `vayu/system_ext/mapping/${version}.cil`,
      'vayu/product/product_sepolicy.cil', `vayu/product/mapping/${version}.cil`, 'vayu/odm/odm_sepolicy.cil'];
    const selected = [...required, ...optional.filter(name => fs.existsSync(path.join(policy, name)))];
    for (const name of required) if (!fs.existsSync(path.join(policy, name))) throw new Error(`Missing original stock policy input: ${name}`);
    const compile = spawnSync('secilc', ['-m', '-M', 'true', '-G', '-N', '-c', '30', '-o', path.join(work, 'stock-policy'),
      '-f', '/dev/null', ...selected.map(name => path.join(policy, name))],
    { encoding: 'utf8', timeout: 120000, maxBuffer: 4 * 1024 * 1024 });
    if (compile.error) throw compile.error;
    fs.writeFileSync(path.join(reports, 'stock-vayu-compile.txt'), `${compile.stdout ?? ''}${compile.stderr ?? ''}`.split(work).join('<policy-work>'));
    const types = new Set();
    for (const name of selected) {
      for (const match of fs.readFileSync(path.join(policy, name), 'utf8').matchAll(/\(type(?:alias)?\s+([^\s()]+)\s*\)/g)) types.add(match[1]);
    }
    const missing = new Map();
    for (const filename of files(path.join(policy, 'donor')).filter(name => name.endsWith('_contexts'))) {
      const logical = path.relative(policy, filename);
      for (const match of fs.readFileSync(filename, 'utf8').matchAll(/u:object_r:([a-zA-Z0-9_]+):s0/g)) {
        if (!types.has(match[1])) {
          if (!missing.has(match[1])) missing.set(match[1], new Set());
          missing.get(match[1]).add(logical);
        }
      }
    }
    const missingDonorContextTypes = [...missing].map(([type, contexts]) => ({ type, contextFiles: [...contexts] }));
    const report = { schema: 1, source: roms, vendorMappingVersion: version, stockVayuCompiled: compile.status === 0,
      compileFlags: '-m -M true -G -N -c 30', selectedStockInputs: selected,
      declaredStockTypes: types.size, missingDonorContextTypes, policyTransplanted: false,
      frameworkPolicyAdapted: false, devicePolicyLoaded: false, readyToPackage: false };
    fs.writeFileSync(path.join(reports, 'platform-policy.json'), JSON.stringify(report, null, 2));
    execFileSync('tar', ['-czf', path.join(reports, 'policy-text-inputs.tar.gz'), '-C', policy, 'vayu', 'donor']);
    const summary = '# Complete vayu policy and Android 10 context comparison\n\n'
      + `Original vayu platform/vendor/system_ext/product/ODM policy assembly: ${report.stockVayuCompiled ? 'compiled' : 'failed'}. Android 10 donor context types absent from that assembly: ${missingDonorContextTypes.length}.\n\n`
      + 'Compilation uses Android init policy assembly flags, including -N. This is a source/label comparison, not a completed policy backport or proof of framework compatibility. No policy was transplanted, loaded on the phone or installed into a ROM.\n';
    fs.writeFileSync(path.join(reports, 'summary.md'), summary);
    console.log(summary);
    if (!report.stockVayuCompiled) process.exitCode = 1;
  } finally {
    for (const directory of [...mounts].reverse()) {
      try { unmount(directory); } catch { console.error(`Unable to unmount ${directory}`); }
    }
    if (!mounts.length) fs.rmSync(work, { recursive: true, force: true });
  }
}

main().catch(error => {
  const reports = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../platform-policy-reports');
  fs.mkdirSync(reports, { recursive: true });
  fs.writeFileSync(path.join(reports, 'error.txt'), error.stack ?? error.message);
  console.error(error.stack);
  process.exitCode = 1;
});
