import * as fs from 'node:fs';
import * as path from 'node:path';
import { tmpdir } from 'node:os';
import { fileHash } from './cache.mjs';

// Runtime inputs may be root-owned or restored read-only. Never chmod caches.
export async function executableLinkerCopy(source) {
  const directory = fs.mkdtempSync(path.join(tmpdir(), 'vayu-runtime-linker-'));
  const executable = path.join(directory, path.basename(source));
  fs.copyFileSync(source, executable, fs.constants.COPYFILE_EXCL);
  if (await fileHash(executable) !== await fileHash(source)) throw new Error('Copied Android linker checksum differs');
  fs.chmodSync(executable, 0o755);
  return executable;
}
