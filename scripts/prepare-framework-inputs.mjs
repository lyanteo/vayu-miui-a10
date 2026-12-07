import * as fs from 'node:fs';
import * as path from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { execFileSync } from 'node:child_process';
import { checkChecksum, fileHash } from './cache.mjs';
import { extractMember, parseReadelf } from './native-audit.mjs';

const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
export const frameworkRoot = path.join(project, '.framework-input');

export async function verifiedFrameworkInputs() {
  const rom = JSON.parse(fs.readFileSync(path.join(project, 'roms.json'))).find(item => item.role === 'donor');
  const manifest = JSON.parse(fs.readFileSync(path.join(frameworkRoot, 'manifest.json')));
  if (manifest.schema !== 1 || manifest.source?.md5 !== rom.md5 || manifest.source?.version !== rom.version
    || !manifest.files?.length) throw new Error('Framework input source differs from selected donor');
  const names = new Set();
  for (const item of manifest.files) {
    if (!/^(lib|lib64)\/[A-Za-z0-9+_.-]+\.so$/.test(item.path) || names.has(item.path)) throw new Error('Invalid framework input path');
    names.add(item.path);
    const filename = path.join(frameworkRoot, item.path);
    if (!fs.lstatSync(filename).isFile() || fs.realpathSync(filename) !== filename
      || await fileHash(filename) !== item.sha256) throw new Error('Framework input checksum differs');
  }
  return manifest;
}

async function main() {
  if (fs.existsSync(path.join(frameworkRoot, 'manifest.json'))) {
    const manifest = await verifiedFrameworkInputs();
    console.log(`Verified ${manifest.files.length} donor framework runtime files.`);
    return;
  }
  const rom = JSON.parse(fs.readFileSync(path.join(project, 'roms.json'))).find(item => item.role === 'donor');
  const archive = path.join(project, '.rom-cache/roms', `${rom.md5}.zip`);
  await checkChecksum(archive, rom.md5);
  const work = fs.mkdtempSync(path.join(tmpdir(), 'vayu-framework-input-'));
  const mount = path.join(work, 'system');
  let mounted = false;
  try {
    const transfer = execFileSync('unzip', ['-p', archive, 'system.transfer.list'], { encoding: 'utf8' });
    const image = path.join(work, 'system.img');
    await extractMember(archive, 'system.new.dat.br', image, transfer);
    fs.mkdirSync(mount);
    execFileSync('mount', ['-t', 'ext4', '-o', 'ro,noload,loop', image, mount]);
    mounted = true;
    const root = fs.existsSync(path.join(mount, 'system/build.prop')) ? path.join(mount, 'system') : mount;
    const files = [];
    for (const directory of ['lib', 'lib64']) {
      const queue = ['liblog.so'];
      const seen = new Set(['libc.so', 'libdl.so', 'libm.so', 'ld-android.so']);
      while (queue.length) {
        const name = queue.shift();
        if (seen.has(name)) continue;
        seen.add(name);
        if (!/^[A-Za-z0-9+_.-]+\.so$/.test(name)) throw new Error('Invalid framework DT_NEEDED');
        const member = [`${directory}/${name}`, `${directory}/bootstrap/${name}`,
          `apex/com.android.runtime.release/${directory}/bionic/${name}`,
          `apex/com.android.runtime/${directory}/bionic/${name}`]
          .find(item => fs.existsSync(path.join(root, item)) && fs.lstatSync(path.join(root, item)).isFile());
        if (!member) throw new Error(`Donor logging dependency not found: ${directory}/${name}`);
        const source = path.join(root, member);
        const header = fs.readFileSync(source).subarray(0, 20);
        if (header.subarray(0, 4).toString('hex') !== '7f454c46' || header[5] !== 1
          || header[4] !== (directory === 'lib' ? 1 : 2) || header.readUInt16LE(18) !== (directory === 'lib' ? 40 : 183)) {
          throw new Error('Framework dependency ABI differs');
        }
        const { needed, soname } = parseReadelf(execFileSync('readelf', ['--wide', '--dynamic', source], { encoding: 'utf8' }));
        if (soname !== name) throw new Error('Framework dependency SONAME differs');
        const target = path.join(frameworkRoot, directory, name);
        fs.mkdirSync(path.dirname(target), { recursive: true });
        fs.copyFileSync(source, target);
        fs.chmodSync(target, 0o644);
        files.push({ path: `${directory}/${name}`, abi: directory === 'lib' ? 'ELF32-machine40' : 'ELF64-machine183',
          source: `/system/${member}`, needed, bytes: fs.statSync(target).size, sha256: await fileHash(target) });
        queue.push(...needed);
      }
    }
    fs.writeFileSync(path.join(frameworkRoot, 'manifest.json'), JSON.stringify({ schema: 1, source: rom, files }, null, 2));
    await verifiedFrameworkInputs();
    console.log(`Collected ${files.length} checksum-verified donor logging dependencies; no vendor files selected.`);
  } finally {
    if (mounted) {
      try { execFileSync('umount', [mount]); mounted = false; }
      catch { console.error(`Unable to unmount framework input image: ${mount}`); }
    }
    if (!mounted) fs.rmSync(work, { recursive: true, force: true });
  }
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  main().catch(error => { console.error(error.stack); process.exitCode = 1; });
}
