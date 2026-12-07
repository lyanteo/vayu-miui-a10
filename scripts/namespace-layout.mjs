import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileHash } from './cache.mjs';

export async function prepareNamespaceDirectory(directory, names) {
  const target = path.join(directory, 'isolated');
  fs.mkdirSync(target);
  for (const name of names) {
    if (!/^[A-Za-z0-9+_.-]+\.so$/.test(name)
      || ['libc.so', 'libdl.so', 'libm.so', 'framework-liblog.so'].includes(name)) continue;
    const source = path.join(directory, name);
    if (!fs.lstatSync(source).isFile() || fs.realpathSync(source) !== source) throw new Error('Namespace inputs must be regular files');
    const destination = path.join(target, name);
    fs.copyFileSync(source, destination, fs.constants.COPYFILE_EXCL);
    fs.chmodSync(destination, 0o644);
    if (await fileHash(source) !== await fileHash(destination)) throw new Error('Namespace copy checksum differs');
  }
  return target;
}
