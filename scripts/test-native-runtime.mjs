import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { fileHash } from './cache.mjs';
import { prepareNamespaceDirectory } from './namespace-layout.mjs';

const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

async function main() {
  if (!process.argv[2]) throw new Error('Supply an extracted native-runtime diagnostic directory');
  if (process.env.LD_PRELOAD) throw new Error('Start with LD_PRELOAD= node scripts/test-native-runtime.mjs <directory> so Termux exec hooks cannot rewrite the ARM32 environment');
  const root = fs.realpathSync(process.argv[2]);
  const manifest = JSON.parse(fs.readFileSync(path.join(root, 'manifest.json')));
  const roms = JSON.parse(fs.readFileSync(path.join(project, 'roms.json')));
  const includeBinder = manifest.binderTestsIncluded === true;
  const includeNamespace = manifest.namespaceTestsIncluded === true;
  if (manifest.cxxUnwindDependencyPatched === true) {
    if (!includeNamespace || manifest.cxxPatches?.length !== 2) throw new Error('Patched C++ runtime requires two isolated namespace results');
    for (const item of manifest.cxxPatches) {
      const directory = item.abi === 'ELF32-machine40' ? 'lib' : item.abi === 'ELF64-machine183' ? 'lib64' : null;
       if (!directory || item.originalCacheUnchanged !== true || item.versionedSymbolsPreserved !== true
         || item.loadedDataPreserved !== true || item.zeroFillPreserved !== true
         || item.addedDependency !== 'libvayu_unwind_compat.so'
        || manifest.files.find(entry => entry.path === `${directory}/libc++.so`)?.sha256 !== item.patchedSha256
        || manifest.files.find(entry => entry.path === `${directory}/libvayu_unwind_compat.so`)?.sha256 !== item.bridgeSha256) throw new Error('Patched C++ runtime provenance differs');
    }
  }
  if (includeNamespace && !includeBinder) throw new Error('Namespace diagnostics require Binder files');
  if (manifest.schema !== 1 || (!includeBinder && manifest.files?.length !== 18)
    || (includeBinder && (!Array.isArray(manifest.files) || manifest.files.length < 20 || manifest.files.length > 80))
    || manifest.tests?.length !== 2) {
    throw new Error('Exactly two ABI diagnostic sets are required');
  }
  for (const rom of roms) {
    if (manifest.source?.[rom.role]?.md5 !== rom.md5 || manifest.source[rom.role].version !== rom.version) {
      throw new Error('Diagnostic source differs from the selected ROM pair');
    }
  }
  const property = key => {
    const run = spawnSync('/system/bin/getprop', [key], { encoding: 'utf8' });
    if (run.status !== 0) throw new Error('Android properties unavailable');
    return run.stdout.trim();
  };
  if (property('ro.product.device') !== 'vayu') throw new Error('Native diagnostics require the selected vayu device');
  const supported = property('ro.product.cpu.abilist').split(',');
  const expected = ['control', 'unwind-test', 'libvayu_throw_test.so', 'libvayu_unwind_compat.so',
    'libc++.so', 'libc.so', 'libdl.so', 'libm.so'];
  if (includeBinder) expected.push('binder-test', 'libbinder_ndk.so', 'libandroid_runtime_lazy.so', 'libbase.so',
    'libbinder.so', 'libutils.so', 'liblog.so', 'libcutils.so', 'libprocessgroup.so', 'libvndksupport.so',
    'libcgrouprc.so', 'libdl_android.so');
  if (includeNamespace) expected.push('namespace-test', 'libvayu_namespace_binder.so', 'libvayu_namespace_unwind.so');
  const frameworkPaths = new Map();
  if (includeNamespace) {
    if (!manifest.frameworkDependencies?.length) throw new Error('Original donor framework dependencies required');
    for (const entry of manifest.frameworkDependencies) {
      if (!/^(lib|lib64)\/[A-Za-z0-9+_.-]+\.so$/.test(entry.path)) throw new Error('Invalid framework dependency path');
      const [directory, name] = entry.path.split('/');
      const filename = `${directory}/framework/${name}`;
      if (frameworkPaths.has(filename)) throw new Error('Duplicate framework dependency');
      frameworkPaths.set(filename, entry);
    }
  }
  const names = new Set();
  for (const entry of manifest.files) {
    const parts = entry.path.split('/');
    const [directory, name] = parts;
    const wide = directory === 'lib64';
    const frameworkEntry = frameworkPaths.get(entry.path);
    if (!['lib', 'lib64'].includes(directory) || names.has(entry.path)
      || (frameworkEntry ? frameworkEntry.sha256 !== entry.sha256 || frameworkEntry.bytes !== entry.bytes
        : parts.length !== 2 || ![...expected, wide ? 'linker64' : 'linker'].includes(name))) {
      throw new Error('Unexpected or duplicate diagnostic path');
    }
    names.add(entry.path);
    const filename = path.join(root, entry.path);
    if (!fs.lstatSync(filename).isFile() || fs.realpathSync(filename) !== filename
      || fs.statSync(filename).size !== entry.bytes || await fileHash(filename) !== entry.sha256) {
      throw new Error(`Diagnostic checksum or file type mismatch: ${entry.path}`);
    }
    const header = fs.readFileSync(filename).subarray(0, 20);
    if (header.length !== 20 || header.subarray(0, 4).toString('hex') !== '7f454c46'
      || header[4] !== (wide ? 2 : 1) || header[5] !== 1 || header.readUInt16LE(18) !== (wide ? 183 : 40)
      || entry.abi !== (wide ? 'ELF64-machine183' : 'ELF32-machine40')) throw new Error('Diagnostic ELF ABI mismatch');
    fs.chmodSync(filename, [wide ? 'linker64' : 'linker', 'control', 'unwind-test', 'binder-test', 'namespace-test'].includes(name) ? 0o755 : 0o644);
  }
  const results = [];
  for (const [directory, abi, androidAbi, linker] of [
    ['lib', 'ELF32-machine40', 'armeabi-v7a', 'linker'],
    ['lib64', 'ELF64-machine183', 'arm64-v8a', 'linker64'],
  ]) {
    if (!supported.includes(androidAbi)) throw new Error(`Phone cannot execute ${androidAbi}`);
    const env = { ...process.env, LD_LIBRARY_PATH: path.join(root, directory) };
    delete env.LD_PRELOAD;
    delete env.LD_DEBUG;
    const diagnostics = [['control', 'Android 10 linker/libc control passed'],
      ['unwind-test', '100 stack destructors and backtrace passed']];
    if (includeBinder) diagnostics.push(['binder-test', '16 local Parcel round trips, malformed/unknown transactions and weak lifetime passed']);
    for (const [name, marker] of diagnostics) {
      const run = spawnSync(path.join(root, directory, linker), [path.join(root, directory, name)],
        { cwd: root, env, encoding: 'utf8', timeout: 15000, maxBuffer: 1024 * 1024 });
      const log = `${run.stdout ?? ''}${run.stderr ?? ''}${run.error ? `\n${run.error.message}\n` : ''}`;
      const extendedCleanupPassed = name !== 'unwind-test' || log.includes('Nested cleanup, nested exceptions and rethrow passed');
      const passed = run.status === 0 && log.includes(marker) && extendedCleanupPassed;
      const filename = `${directory}-${name}.txt`;
      fs.writeFileSync(path.join(root, filename), log);
      results.push({ abi, test: name, passed, extendedCleanupPassed, exit: run.status, signal: run.signal, log: filename });
      console.log(`${abi} ${name}: ${passed ? 'passed' : 'failed'}\n${log}`);
      if (!passed && name === 'unwind-test') {
        const trace = spawnSync(path.join(root, directory, linker), [path.join(root, directory, name)],
          { cwd: root, env: { ...env, LIBUNWIND_PRINT_UNWINDING: '1' }, encoding: 'utf8', timeout: 15000, maxBuffer: 1024 * 1024 });
        fs.writeFileSync(path.join(root, `${directory}-unwind-trace.txt`), `${trace.stdout ?? ''}${trace.stderr ?? ''}`);
      }
    }
    if (includeNamespace) {
      const abiRoot = path.join(root, directory);
      const isolated = await prepareNamespaceDirectory(abiRoot,
        manifest.files.filter(item => item.path.startsWith(`${directory}/`) && item.path.split('/').length === 2).map(item => path.basename(item.path)));
      try {
        const run = spawnSync(path.join(abiRoot, linker), [path.join(abiRoot, 'namespace-test'),
          isolated, path.join(abiRoot, 'framework/liblog.so'), manifest.cxxUnwindDependencyPatched === true ? 'binder-cxx' : 'binder'],
          { cwd: root, env: { ...env, LD_LIBRARY_PATH: `${path.join(abiRoot, 'framework')}:${abiRoot}` },
            encoding: 'utf8', timeout: 15000, maxBuffer: 2 * 1024 * 1024 });
        const log = `${run.stdout ?? ''}${run.stderr ?? ''}${run.error ? `\n${run.error.message}` : ''}`;
        const filename = `${directory}-namespace-test.txt`;
        fs.writeFileSync(path.join(root, filename), log);
        const passed = run.status === 0 && log.includes('Namespace isolation, negative controls and unwind passed')
          && log.includes('Namespace Binder local Parcel passed')
          && (manifest.cxxUnwindDependencyPatched !== true || log.includes('C++ runtime transitive unwind dependency loaded before diagnostics'));
        results.push({ abi, test: 'namespace-test', passed, exit: run.status, signal: run.signal,
          binderDriverIpcTested: false, fullRomNamespaceValidated: false, log: filename });
        console.log(`${abi} namespace-test: ${passed ? 'passed' : 'failed'}\n${log}`);
      } finally { fs.rmSync(isolated, { recursive: true, force: true }); }
    }
  }
  const result = { schema: 1, source: manifest.source, unwindRun: manifest.unwindRun,
    device: 'vayu', androidRelease: property('ro.build.version.release'), androidSdk: property('ro.build.version.sdk'),
    kernelReleaseFromProc: fs.readFileSync('/proc/sys/kernel/osrelease', 'utf8').trim(),
    supportedAbis: supported, runtime: 'Original Android 10 donor linker/libc with vayu VNDK 30 libc++',
    nativeTestsPassed: results.every(item => item.passed), results,
    binderTestsIncluded: includeBinder, namespaceTestsIncluded: includeNamespace,
    cxxUnwindDependencyPatched: manifest.cxxUnwindDependencyPatched === true,
    namespaceHarnessPassed: includeNamespace ? results.filter(item => item.test === 'namespace-test').every(item => item.passed) : null,
    fullRomNamespaceValidated: false, binderDriverIpcTested: false,
    phonePartitionsWritten: false, installedInRom: false, deviceBootTested: false };
  fs.writeFileSync(path.join(root, 'native-execution.json'), JSON.stringify(result, null, 2));
  if (!result.nativeTestsPassed) process.exitCode = 1;
}

main().catch(error => { console.error(error.stack); process.exitCode = 1; });
