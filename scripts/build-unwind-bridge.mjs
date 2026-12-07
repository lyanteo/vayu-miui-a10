import * as fs from 'node:fs';
import { executableLinkerCopy } from './runtime-linker.mjs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { runtimeRoot, verifiedRuntimeInputs } from './prepare-runtime-inputs.mjs';
import { parseReadelf } from './native-audit.mjs';
import { exposeUnwindSymbols } from './unwind-exports.mjs';

const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const reports = path.join(project, 'unwind-reports');
async function main() {
const source = await verifiedRuntimeInputs();
const sdk = process.env.ANDROID_HOME ?? '/usr/local/lib/android/sdk';
const ndkRoot = path.join(sdk, 'ndk');
const ndk = [process.env.ANDROID_NDK_LATEST_HOME, process.env.ANDROID_NDK_HOME,
  ...(fs.existsSync(ndkRoot) ? fs.readdirSync(ndkRoot).sort((a, b) => b.localeCompare(a, undefined, { numeric: true }))
    .map(name => path.join(ndkRoot, name)) : [])].filter(Boolean)
  .find(directory => fs.existsSync(path.join(directory, 'toolchains/llvm/prebuilt/linux-x86_64/bin/clang++')));
if (!ndk) throw new Error('Android NDK not found');
const compiler = path.join(ndk, 'toolchains/llvm/prebuilt/linux-x86_64/bin/clang++');
const results = [];
fs.mkdirSync(reports, { recursive: true });
const readElf = filename => parseReadelf(execFileSync('readelf', ['--wide', '--dynamic', '--dyn-syms', filename], { encoding: 'utf8' }));
for (const [abi, target, directory, qemu, linker] of [
  ['ELF32-machine40', 'armv7a-linux-androideabi', 'lib', 'qemu-arm', 'linker'],
  ['ELF64-machine183', 'aarch64-linux-android', 'lib64', 'qemu-aarch64', 'linker64'],
]) {
  const output = path.join(reports, directory);
  fs.mkdirSync(output, { recursive: true });
  const cxx = path.join(runtimeRoot, 'vndk30', directory, 'libc++.so');
  const needed = readElf(cxx).versionedImports.filter(item => item.version === 'LIBC_R').map(item => item.name);
  let archive = execFileSync(compiler, ['-target', `${target}29`, '--print-file-name=libunwind.a'], { encoding: 'utf8' }).trim();
  if (!path.isAbsolute(archive) || !fs.existsSync(archive)) throw new Error('Android NDK libunwind archive not found');
  let archiveSource = `Android NDK ${path.relative(ndk, archive)}`;
  let downloadedArchive = false;
  let androidSource;
  let sourcePatch;
  if (abi === 'ELF32-machine40') {
    // Android 11 bionic uses external/libunwind_llvm specifically for ARM32.
    // Its EHABI implementation must match the original Android 11 libc++.
    const repository = 'https://android.googlesource.com/platform/external/libunwind_llvm';
    const revision = 'b015df41c165ab31a0a63ff1319ef14dd7d52e7a';
    androidSource = path.join(output, 'android-unwind-source');
    execFileSync('git', ['clone', '--quiet', '--depth', '1', '--branch', 'android-11.0.0_r48', repository, androidSource], { timeout: 120000 });
    const head = execFileSync('git', ['-C', androidSource, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();
    if (head !== revision) throw new Error('Android ARM32 unwind source revision differs');
    const patch = path.join(project, 'compat/android-arm-unwind-resume.patch');
    execFileSync('git', ['-C', androidSource, 'apply', '--check', patch]);
    execFileSync('git', ['-C', androidSource, 'apply', patch]);
    sourcePatch = { file: 'compat/android-arm-unwind-resume.patch',
      sha256: createHash('sha256').update(fs.readFileSync(patch)).digest('hex') };
    const sources = ['libunwind.cpp', 'Unwind-EHABI.cpp', 'Unwind-sjlj.c', 'UnwindLevel1-gcc-ext.c',
      'UnwindLevel1.c', 'UnwindRegistersSave.S', 'UnwindRegistersRestore.S'];
    const compiled = [];
    for (const name of sources) {
      const object = path.join(output, `${name.replace(/[^A-Za-z0-9]/g, '_')}.o`);
      const cpp = name.endsWith('.cpp');
      execFileSync(cpp ? compiler : path.join(path.dirname(compiler), 'clang'), [
        '-target', `${target}29`, '-O2', '-fPIC', '-funwind-tables', '-D_LIBUNWIND_USE_DLADDR=0',
        `-I${path.join(androidSource, 'include')}`, `-I${path.join(androidSource, 'src')}`,
        ...(cpp ? ['-std=c++14', '-fexceptions', '-fno-rtti'] : []), '-c', path.join(androidSource, 'src', name), '-o', object]);
      compiled.push(object);
    }
    archive = path.join(output, 'libunwind-android.a');
    execFileSync(path.join(path.dirname(compiler), 'llvm-ar'), ['rcs', archive, ...compiled]);
    for (const object of compiled) fs.unlinkSync(object);
    for (const name of ['LICENSE.TXT', 'NOTICE']) if (fs.existsSync(path.join(androidSource, name))) {
      fs.copyFileSync(path.join(androidSource, name), path.join(output, `${name}.txt`));
    }
    archiveSource = `${repository}/+/${revision}`;
    downloadedArchive = true;
  }
  const ar = path.join(path.dirname(compiler), 'llvm-ar');
  const objects = path.join(output, 'objects');
  fs.mkdirSync(objects);
  const members = execFileSync(ar, ['t', archive], { encoding: 'utf8' }).trim().split('\n');
  if (new Set(members).size !== members.length || members.some(name => !/^[A-Za-z0-9_.-]+\.o$/.test(name))) {
    throw new Error('Unexpected unwind archive object names');
  }
  execFileSync(ar, ['x', archive], { cwd: objects });
  const promoted = [];
  for (const member of members) {
    const filename = path.join(objects, member);
    const rewritten = exposeUnwindSymbols(fs.readFileSync(filename));
    fs.writeFileSync(filename, rewritten.bytes);
    promoted.push(...rewritten.exports);
  }
  const exportedArchive = path.join(output, 'libunwind-exported.a');
  execFileSync(ar, ['rcs', exportedArchive, ...members.map(name => path.join(objects, name))]);
  const map = path.join(output, 'unwind.map');
  if (!promoted.length) throw new Error('No unwind ABI definitions found in the NDK archive');
  fs.writeFileSync(map, `LIBC_R { global: ${[...new Set(promoted)].map(name => `${name};`).join(' ')} local: *; };\n`);
  const empty = path.join(output, 'empty.cpp');
  fs.writeFileSync(empty, '// Unwinder implementation comes from the Android NDK libunwind archive.\n');
  const shim = path.join(output, 'libvayu_unwind_compat.so');
  execFileSync(compiler, ['-target', `${target}29`, '-shared', '-fPIC', '-nostdlib++', '-unwindlib=none',
    '-Wl,--whole-archive', exportedArchive, '-Wl,--no-whole-archive', empty, '-ldl',
    `-Wl,--version-script=${map}`, '-Wl,-soname,libvayu_unwind_compat.so', '-Wl,--no-undefined',
    '-Wl,-z,relro', '-Wl,-z,now', '-o', shim]);
  const metadata = readElf(shim);
  const uncovered = needed.filter(name => !metadata.versionedExports.some(item => item.name === name && item.version === 'LIBC_R'));
  if (uncovered.length) throw new Error(`Unwind bridge exports missing: ${uncovered.join(', ')}`);
  const common = ['-target', `${target}30`, '-fexceptions', '-funwind-tables', '-fno-inline', '-nostdlib++', '-unwindlib=none',
    `-L${path.dirname(cxx)}`, `-L${output}`, '-Wl,--no-as-needed', '-lvayu_unwind_compat', '-l:libc++.so',
    '-Wl,--no-undefined', '-Wl,-z,now'];
  const throwing = path.join(output, 'libvayu_throw_test.so');
  execFileSync(compiler, [...common, '-shared', '-fPIC', path.join(project, 'tests/unwind-throw.cpp'),
    '-Wl,-soname,libvayu_throw_test.so', '-o', throwing]);
  const executable = path.join(output, 'unwind-test');
  execFileSync(compiler, [...common, path.join(project, 'tests/unwind-runtime.cpp'), '-lvayu_throw_test', '-o', executable]);
  const search = [output, path.dirname(cxx), path.join(runtimeRoot, 'donor', directory)].join(':');
  const stockLinker = await executableLinkerCopy(path.join(runtimeRoot, 'donor/bin', linker));
  const controlSource = path.join(output, 'control.c');
  const control = path.join(output, 'control');
  fs.writeFileSync(controlSource, '#include <stdio.h>\nint main(void) { puts("Android 10 linker/libc control passed"); return 0; }\n');
  execFileSync(compiler, ['-target', `${target}29`, '-nostdlib++', '-unwindlib=none', controlSource, '-o', control]);
  const controlRun = spawnSync(qemu, ['-E', `LD_LIBRARY_PATH=${search}`, stockLinker, control],
    { encoding: 'utf8', timeout: 30000, maxBuffer: 1024 * 1024 });
  const controlLog = `${controlRun.stdout ?? ''}${controlRun.stderr ?? ''}`;
  fs.writeFileSync(path.join(output, 'control.txt'), controlLog);
  if (controlRun.status !== 0) {
    const trace = spawnSync(qemu, ['-strace', '-E', `LD_LIBRARY_PATH=${search}`, stockLinker, control],
      { encoding: 'utf8', timeout: 30000, maxBuffer: 4 * 1024 * 1024 });
    fs.writeFileSync(path.join(output, 'control-trace.txt'), `${trace.stdout ?? ''}${trace.stderr ?? ''}`);
  }
  const run = spawnSync(qemu, ['-E', `LD_LIBRARY_PATH=${search}`, stockLinker, executable],
    { encoding: 'utf8', timeout: 60000, maxBuffer: 4 * 1024 * 1024 });
  const log = `${run.stdout ?? ''}${run.stderr ?? ''}`;
  if (run.status !== 0) {
    const trace = spawnSync(qemu, ['-E', `LD_LIBRARY_PATH=${search}`,
      '-E', 'LIBUNWIND_PRINT_UNWINDING=1', stockLinker, executable],
      { encoding: 'utf8', timeout: 30000, maxBuffer: 4 * 1024 * 1024 });
    fs.writeFileSync(path.join(output, 'exception-unwind-trace.txt'), `${trace.stdout ?? ''}${trace.stderr ?? ''}`);
  }
  fs.writeFileSync(path.join(output, 'test-elf.txt'), execFileSync('readelf', ['--wide', '--dynamic', '--dyn-syms', '--unwind', executable]));
  fs.writeFileSync(path.join(output, 'throw-elf.txt'), execFileSync('readelf', ['--wide', '--dynamic', '--dyn-syms', '--unwind', throwing]));
  fs.writeFileSync(path.join(output, 'stock-cxx-elf.txt'), execFileSync('readelf', ['--wide', '--dynamic', '--dyn-syms', '--unwind', cxx], { maxBuffer: 8 * 1024 * 1024 }));
  fs.writeFileSync(path.join(output, 'emulation.txt'), log);
  fs.writeFileSync(path.join(output, 'elf.txt'), execFileSync('readelf', ['--wide', '--dynamic', '--dyn-syms', '--version-info', '--unwind', shim]));
  const result = { abi, target: `${target}29`, archiveSource, sourcePatch,
    archiveSha256: createHash('sha256').update(fs.readFileSync(archive)).digest('hex'), promoted,
    library: `${directory}/libvayu_unwind_compat.so`,
    librarySha256: createHash('sha256').update(fs.readFileSync(shim)).digest('hex'), exports: metadata.versionedExports,
    requiredByStockVndkCxx: needed, emulationExit: run.status, emulationSignal: run.signal,
    controlPassed: controlRun.status === 0 && controlLog.includes('Android 10 linker/libc control passed'),
    extendedCleanupTestsPassed: run.status === 0 && log.includes('Nested cleanup, nested exceptions and rethrow passed'),
    emulationPassed: run.status === 0 && log.includes('100 stack destructors and backtrace passed')
      && log.includes('Nested cleanup, nested exceptions and rethrow passed') };
  results.push(result);
  fs.rmSync(objects, { recursive: true, force: true });
  fs.unlinkSync(exportedArchive);
  if (downloadedArchive) fs.unlinkSync(archive);
  if (androidSource) fs.rmSync(androidSource, { recursive: true, force: true });
  console.log(`${abi}: control ${result.controlPassed ? 'passed' : 'failed'}, emulation ${result.emulationPassed ? 'passed' : 'failed'}\n${controlLog}${log}`);
}
const passed = results.every(item => item.controlPassed && item.emulationPassed);
fs.writeFileSync(path.join(reports, 'unwind-build.json'), JSON.stringify({ schema: 1, source: source.source,
  ndk: fs.readFileSync(path.join(ndk, 'source.properties'), 'utf8').trim(),
  donorRuntime: 'Android 10 stock linker/libc; vayu VNDK 30 libc++',
  emulatorTestsPassed: passed, installedInRom: false, deviceBootTested: false, results }, null, 2));
const summary = '# Android 10 unwind bridge execution check\n\n'
  + results.map(item => `- ${item.abi}: stock Android 10 linker/libc with vayu libc++; cross-library exception/destructor/backtrace test ${item.emulationPassed ? 'passed' : 'failed'}.`).join('\n')
  + '\n\nQEMU tests CPU execution and dynamic linking on the host; it does not validate phone hardware or a complete vendor namespace. No phone partition was accessed.\n';
fs.writeFileSync(path.join(reports, 'summary.md'), summary);
if (!passed) process.exitCode = 1;
}

main().catch(error => {
  fs.mkdirSync(reports, { recursive: true });
  fs.writeFileSync(path.join(reports, 'error.txt'), error.stack ?? error.message);
  console.error(error.stack);
  process.exitCode = 1;
});
