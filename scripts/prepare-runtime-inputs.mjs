import * as fs from 'node:fs';
import * as path from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { execFileSync } from 'node:child_process';
import { checkChecksum, fileHash } from './cache.mjs';
import { extractMember, parseReadelf } from './native-audit.mjs';

const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
export const runtimeRoot = path.join(project, '.compat-input');

export async function verifiedRuntimeInputs() {
  const roms = JSON.parse(fs.readFileSync(path.join(project, 'roms.json')));
  const manifest = JSON.parse(fs.readFileSync(path.join(runtimeRoot, 'manifest.json')));
  if (manifest.schema !== 1 || !manifest.files?.length) throw new Error('Runtime input manifest missing');
  for (const role of ['base', 'donor']) {
    const rom = roms.find(item => item.role === role);
    if (manifest.source[role]?.md5 !== rom.md5 || manifest.source[role]?.version !== rom.version) {
      throw new Error('Cached runtime source differs from roms.json');
    }
  }
  for (const item of manifest.files) {
    const filename = path.resolve(runtimeRoot, item.path);
    if (!filename.startsWith(`${runtimeRoot}/`) || !fs.lstatSync(filename).isFile()
      || await fileHash(filename) !== item.sha256) throw new Error(`Runtime input checksum mismatch: ${item.path}`);
  }
  return manifest;
}

async function main() {
  if (fs.existsSync(path.join(runtimeRoot, 'manifest.json'))) {
    const cached = await verifiedRuntimeInputs();
    console.log(`Verified ${cached.files.length} cached runtime source files.`);
    return;
  }
  const roms = JSON.parse(fs.readFileSync(path.join(project, 'roms.json')));
  const work = fs.mkdtempSync(path.join(tmpdir(), 'vayu-runtime-source-'));
  const mounts = [];
  const files = [];
  const binderDependencies = [];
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
  async function copy(source, destination, logicalSource) {
    if (!fs.lstatSync(source).isFile()) throw new Error(`Runtime source must be a regular file: ${source}`);
    const target = path.join(runtimeRoot, destination);
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.copyFileSync(source, target);
    fs.chmodSync(target, 0o644);
    files.push({ path: destination, source: logicalSource, sha256: await fileHash(target), bytes: fs.statSync(target).size });
  }
  function firstFile(root, names) {
    const name = names.find(name => fs.existsSync(path.join(root, name)) && fs.lstatSync(path.join(root, name)).isFile());
    if (!name) throw new Error(`Runtime source not found: ${names.join(', ')}`);
    return name;
  }
  try {
    for (const rom of roms) {
      const archive = path.join(project, '.rom-cache/roms', `${rom.md5}.zip`);
      await checkChecksum(archive, rom.md5);
      const transfer = execFileSync('unzip', ['-p', archive, 'system.transfer.list'], { encoding: 'utf8' });
      const image = path.join(work, 'system.img');
      await extractMember(archive, 'system.new.dat.br', image, transfer);
      const mounted = mount(image, `${rom.role}-system`);
      const root = fs.existsSync(path.join(mounted, 'system/build.prop')) ? path.join(mounted, 'system') : mounted;
      if (rom.role === 'donor') {
        for (const [directory, suffix] of [['lib', ''], ['lib64', '64']]) {
          for (const library of ['libc.so', 'libdl.so', 'libm.so', 'libdl_android.so']) {
            const candidates = [`${directory}/bootstrap/${library}`,
              `apex/com.android.runtime.release/${directory}/bionic/${library}`,
              `apex/com.android.runtime/${directory}/bionic/${library}`];
            if (library === 'libdl_android.so' && !candidates.some(member => fs.existsSync(path.join(root, member)))) continue;
            const member = firstFile(root, candidates);
            await copy(path.join(root, member), `donor/${directory}/${library}`, `/system/${member}`);
          }
          const linker = firstFile(root, [`apex/com.android.runtime.release/bin/linker${suffix}`,
            `apex/com.android.runtime/bin/linker${suffix}`, `bin/linker${suffix}`]);
          await copy(path.join(root, linker), `donor/bin/linker${suffix}`, `/system/${linker}`);
          const log = firstFile(root, [`${directory}/liblog.so`]);
          await copy(path.join(root, log), `donor/${directory}/liblog.so`, `/system/${log}`);
        }
      } else {
        for (const directory of ['lib', 'lib64']) for (const library of ['liblog.so', 'libbinder_ndk.so']) {
          const member = `${directory}/${library}`;
          await copy(path.join(root, member), `vayu/${member}`, `/vayu/system/${member}`);
        }
        await copy(path.join(root, 'lib/libstagefright.so'), 'vayu/lib/libstagefright.so', '/vayu/system/lib/libstagefright.so');
        const apex = firstFile(root, ['apex/com.android.vndk.current.apex']);
        const payload = path.join(work, 'vndk.img');
        await extractMember(path.join(root, apex), 'apex_payload.img', payload);
        const vndk = mount(payload, 'vndk30');
        for (const directory of ['lib', 'lib64']) {
          for (const name of fs.readdirSync(path.join(vndk, directory))) {
            const source = path.join(vndk, directory, name);
            if (name.endsWith('.so') && fs.lstatSync(source).isFile()) {
              await copy(source, `vndk30/${directory}/${name}`, `/vayu/system/${apex}!/${directory}/${name}`);
            }
          }
          // Follow the same lookup order as the isolated Binder executable.
          // Keep donor bionic; supplement only missing stock vayu dependencies.
          const queue = ['libbinder_ndk.so', 'liblog.so'];
          const selected = new Map();
          while (queue.length) {
            const name = queue.shift();
            if (selected.has(name)) continue;
            if (!/^[A-Za-z0-9+_.-]+\.so$/.test(name)) throw new Error(`Unexpected DT_NEEDED: ${name}`);
            const bionic = ['libc.so', 'libdl.so', 'libm.so'].includes(name);
            const donorPrivate = name === 'libdl_android.so' && fs.existsSync(path.join(runtimeRoot, `donor/${directory}/${name}`));
            let member = (bionic || donorPrivate ? ['donor'] : ['vayu', 'vndk30', 'donor']).map(role => `${role}/${directory}/${name}`)
              .find(member => fs.existsSync(path.join(runtimeRoot, member)));
            if (!member) {
              if (bionic) throw new Error(`Original Android 10 bionic missing: ${name}`);
              const source = firstFile(root, [`${directory}/${name}`, `${directory}/bootstrap/${name}`,
                `apex/com.android.runtime.release/${directory}/bionic/${name}`,
                `apex/com.android.runtime/${directory}/bionic/${name}`]);
              member = `vayu/${directory}/${name}`;
              await copy(path.join(root, source), member, `/vayu/system/${source}`);
            }
            const filename = path.join(runtimeRoot, member);
            const header = fs.readFileSync(filename).subarray(0, 20);
            if (header.length !== 20 || header.subarray(0, 4).toString('hex') !== '7f454c46'
              || header[4] !== (directory === 'lib' ? 1 : 2) || header[5] !== 1
              || header.readUInt16LE(18) !== (directory === 'lib' ? 40 : 183)) {
              throw new Error(`Binder dependency ABI differs: ${member}`);
            }
            const { needed, soname } = parseReadelf(execFileSync('readelf', ['--wide', '--dynamic', filename], { encoding: 'utf8' }));
            if (soname && soname !== name) throw new Error(`Binder dependency SONAME differs: ${member}`);
            const original = files.find(item => item.path === member);
            if (!original) throw new Error(`Binder dependency has no verified source: ${member}`);
            selected.set(name, { name, ...original, needed });
            queue.push(...needed);
          }
          binderDependencies.push({ abi: directory === 'lib' ? 'ELF32-machine40' : 'ELF64-machine183',
            libraries: [...selected.values()] });
        }
        unmount(vndk);
        fs.unlinkSync(payload);
      }
      unmount(mounted);
      fs.unlinkSync(image);
    }
    const manifest = { schema: 1, source: Object.fromEntries(roms.map(rom => [rom.role, rom])), files, binderDependencies };
    fs.writeFileSync(path.join(runtimeRoot, 'manifest.json'), JSON.stringify(manifest, null, 2));
    await verifiedRuntimeInputs();
    console.log(`Prepared and verified ${files.length} runtime source files from cached stock ROMs.`);
  } finally {
    for (const directory of [...mounts].reverse()) {
      try { unmount(directory); } catch { console.error(`Unable to unmount ${directory}`); }
    }
    if (!mounts.length) fs.rmSync(work, { recursive: true, force: true });
  }
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  main().catch(error => { console.error(error.stack); process.exitCode = 1; });
}
