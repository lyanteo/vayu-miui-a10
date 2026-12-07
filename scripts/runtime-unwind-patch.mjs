import * as fs from 'node:fs';
import * as path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileHash } from './cache.mjs';
import { parseReadelf } from './native-audit.mjs';

const bridgeName = 'libvayu_unwind_compat.so';
const normalize = values => values.map(value => JSON.stringify(value)).sort();
const same = (left, right) => JSON.stringify(left) === JSON.stringify(right);

export function validateCxxUnwindPatch(before, after, bridge) {
  if (before.abi !== after.abi || before.abi !== bridge.abi || before.soname !== 'libc++.so'
    || after.soname !== before.soname || bridge.soname !== bridgeName) throw new Error('C++ runtime patch ABI or SONAME differs');
  for (const field of ['versionedImports', 'versionedExports']) {
    if (!same(normalize(before[field]), normalize(after[field]))) throw new Error(`C++ runtime patch changed ${field}`);
  }
  if (before.needed.includes(bridgeName) || after.needed.filter(name => name === bridgeName).length !== 1
    || !same(before.needed, after.needed.filter(name => name !== bridgeName))) throw new Error('C++ runtime patch must add only unwind dependency');
  const required = before.versionedImports.filter(item => item.version === 'LIBC_R');
  if (!required.length || required.some(request => !bridge.versionedExports.some(item =>
    item.name === request.name && item.version === request.version))) throw new Error('C++ runtime unwind exports missing');
  return required;
}

export async function patchCxxUnwind(source, bridge, destination, abi) {
  if (fs.existsSync(destination)) throw new Error('C++ runtime patch destination already exists');
  const inspect = filename => {
    const bytes = fs.readFileSync(filename);
    if (bytes.length < 20 || bytes.subarray(0, 4).toString('hex') !== '7f454c46' || bytes[5] !== 1
      || `${bytes[4] === 2 ? 'ELF64' : 'ELF32'}-machine${bytes.readUInt16LE(18)}` !== abi) throw new Error('C++ runtime patch ELF ABI differs');
    return { abi, ...parseReadelf(execFileSync('readelf', ['--wide', '--dynamic', '--dyn-syms', filename], { encoding: 'utf8' })) };
  };
  const originalSha256 = await fileHash(source);
  const before = inspect(source);
  const provider = inspect(bridge);
  fs.mkdirSync(path.dirname(destination), { recursive: true });
  fs.copyFileSync(source, destination, fs.constants.COPYFILE_EXCL);
  fs.chmodSync(destination, 0o644);
  execFileSync('patchelf', ['--add-needed', bridgeName, destination]);
  const after = inspect(destination);
  const required = validateCxxUnwindPatch(before, after, provider);
  const headers = execFileSync('readelf', ['--wide', '--program-headers', destination], { encoding: 'utf8' });
  if (/^\s*LOAD\s+.*\sRWE\s/m.test(headers)) throw new Error('C++ runtime patch introduced writable executable segment');
  if (await fileHash(source) !== originalSha256) throw new Error('Original C++ runtime source changed');
  return { abi, originalSha256, patchedSha256: await fileHash(destination), bridgeSha256: await fileHash(bridge),
    addedDependency: bridgeName, required, beforeNeeded: before.needed, afterNeeded: after.needed,
    originalCacheUnchanged: true, versionedSymbolsPreserved: true, scope: 'diagnostic-file-copy-only',
    installedInRom: false, readyToPackage: false };
}
