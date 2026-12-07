import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { execFileSync, spawnSync } from 'node:child_process';
import { runtimeRoot, verifiedRuntimeInputs } from './prepare-runtime-inputs.mjs';
import { fileHash } from './cache.mjs';
import { parseReadelf } from './native-audit.mjs';
import { executableLinkerCopy } from './runtime-linker.mjs';

async function main() {
  const buildOnly = process.env.BINDER_BUILD_ONLY === 'true';
  const source = await verifiedRuntimeInputs();
  const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
  const unwind = path.join(project, 'unwind-input');
  const metadata = JSON.parse(fs.readFileSync(path.join(unwind, 'unwind-build.json')));
  if (metadata.schema !== 1 || metadata.emulatorTestsPassed !== true || metadata.results?.length !== 2) {
    throw new Error('Successful Android 10 unwind execution tests for both ABIs required');
  }
  for (const role of ['base', 'donor']) {
    if (metadata.source[role]?.md5 !== source.source[role].md5) throw new Error('Unwind and Binder runtime sources differ');
  }
  const sdk = process.env.ANDROID_HOME ?? '/usr/local/lib/android/sdk';
  const ndkRoot = path.join(sdk, 'ndk');
  const ndk = [process.env.ANDROID_NDK_LATEST_HOME, process.env.ANDROID_NDK_HOME,
    ...(fs.existsSync(ndkRoot) ? fs.readdirSync(ndkRoot).sort((a, b) => b.localeCompare(a, undefined, { numeric: true }))
      .map(name => path.join(ndkRoot, name)) : [])].filter(Boolean)
    .find(directory => fs.existsSync(path.join(directory, 'toolchains/llvm/prebuilt/linux-x86_64/bin/clang++')));
  if (!ndk) throw new Error('Android NDK not found');
  const compiler = path.join(ndk, 'toolchains/llvm/prebuilt/linux-x86_64/bin/clang++');
  const reports = path.join(project, 'binder-reports');
  fs.mkdirSync(reports, { recursive: true });
  if (source.binderDependencies?.length !== 2) throw new Error('Verified transitive Binder inputs required');
  const results = [];
  for (const [abi, target, directory, qemu, linker] of [
    ['ELF32-machine40', 'armv7a-linux-androideabi29', 'lib', 'qemu-arm', 'linker'],
    ['ELF64-machine183', 'aarch64-linux-android29', 'lib64', 'qemu-aarch64', 'linker64'],
  ]) {
    const output = path.join(reports, directory);
    fs.mkdirSync(output, { recursive: true });
    const vayu = path.join(runtimeRoot, 'vayu', directory);
    const vndk = path.join(runtimeRoot, 'vndk30', directory);
    const shim = path.join(unwind, directory);
    const result = metadata.results.filter(item => item.abi === abi);
    const library = path.join(shim, 'libvayu_unwind_compat.so');
    if (result.length !== 1 || result[0].library !== `${directory}/libvayu_unwind_compat.so`
      || result[0].controlPassed !== true || result[0].emulationPassed !== true
      || !/^[a-f0-9]{64}$/.test(result[0].librarySha256 ?? '')
      || !fs.lstatSync(library).isFile() || await fileHash(library) !== result[0].librarySha256) {
      throw new Error(`Unwind candidate does not match the tested ${abi} build`);
    }
    const header = fs.readFileSync(library).subarray(0, 20);
    const expectedClass = directory === 'lib' ? 1 : 2;
    const expectedMachine = directory === 'lib' ? 40 : 183;
    if (header.length !== 20 || header.subarray(0, 4).toString('hex') !== '7f454c46'
      || header[4] !== expectedClass || header[5] !== 1 || header.readUInt16LE(18) !== expectedMachine) {
      throw new Error(`Unwind candidate ELF header differs for ${abi}`);
    }
    const elf = parseReadelf(execFileSync('readelf', ['--wide', '--dynamic', '--dyn-syms', library], { encoding: 'utf8' }));
    if (!result[0].requiredByStockVndkCxx?.length
      || result[0].requiredByStockVndkCxx.some(name => !elf.versionedExports.some(item => item.name === name && item.version === 'LIBC_R'))) {
      throw new Error(`Unwind candidate ABI or required exports differ for ${abi}`);
    }
    const executable = path.join(output, 'binder-test');
    execFileSync(compiler, ['-target', target, '-nostdlib++', '-unwindlib=none', '-fno-exceptions', '-fno-rtti',
      path.join(project, 'tests/binder-runtime.cpp'), `-L${vayu}`, `-L${vndk}`, `-L${shim}`,
      '-Wl,--no-as-needed', '-lvayu_unwind_compat', '-l:libbinder_ndk.so', '-Wl,-z,now', '-o', executable]);
    const search = [output, shim, vayu, vndk, path.join(runtimeRoot, 'donor', directory)].join(':');
    const stockLinker = await executableLinkerCopy(path.join(runtimeRoot, 'donor/bin', linker));
    const run = buildOnly ? { status: null, signal: null, stdout: '', stderr: '' } : spawnSync(qemu, ['-E', `LD_LIBRARY_PATH=${search}`, stockLinker, executable],
      { encoding: 'utf8', timeout: 60000, maxBuffer: 4 * 1024 * 1024 });
    const log = `${run.stdout ?? ''}${run.stderr ?? ''}`;
    const loadedRuntimePaths = [...log.matchAll(/^Loaded runtime: (.+)$/gm)].map(match => match[1]);
    fs.writeFileSync(path.join(output, 'emulation.txt'), log);
    const parcelPassed = run.status === 0 && log.includes('16 local Parcel round trips, malformed/unknown transactions and weak lifetime passed');
    const passed = parcelPassed && log.includes('VINTF stability marking and destruction passed');
    const executionStage = passed ? 'completed' : /CANNOT LINK EXECUTABLE/.test(log) ? 'dynamic-linker' : 'program';
    results.push({ abi, binderSourceSha256: await fileHash(path.join(vayu, 'libbinder_ndk.so')),
      unwindLibrarySha256: result[0].librarySha256,
      dependencies: source.binderDependencies.find(item => item.abi === abi)?.libraries,
      executableSha256: await fileHash(executable), executionStage: buildOnly ? 'built-only' : executionStage,
      loadedRuntimePaths, dependencyGraphIsLookupModel: true,
      parcelRoundTripsPassed: parcelPassed, weakLifetimePassed: parcelPassed,
      emulationPassed: passed, exit: run.status, signal: run.signal });
    console.log(`${abi}: ${buildOnly ? 'built for native execution; not executed' : passed ? 'passed' : 'failed'}\n${log}`);
  }
  const passed = results.every(item => item.emulationPassed);
  fs.writeFileSync(path.join(reports, 'binder-execution.json'), JSON.stringify({ schema: 1, source: source.source,
    unwindRun: process.env.UNWIND_RUN_ID,
    donorRuntime: 'Android 10 linker/libc with selected vayu VNDK 30, liblog and libbinder_ndk',
    builtOnly: buildOnly, localBinderTestsPassed: buildOnly ? null : passed, binderDriverIpcTested: false, frameworkHalTested: false,
    installedInRom: false, deviceBootTested: false, results }, null, 2));
  const summary = '# Stock vayu Binder NDK on Android 10\n\n'
    + results.map(item => `- ${item.abi}: ${item.executionStage === 'built-only' ? 'built for native execution; not executed' : item.executionStage === 'dynamic-linker' ? 'dynamic linking failed before the test could start' : `extended local Binder test ${item.emulationPassed ? 'passed' : 'did not complete'}`}.`).join('\n')
    + '\n\nThe extended test also checks 16 local Parcel round trips, 64-bit values, booleans, malformed/unknown transactions and weak-reference lifetime. This executes original Binder code using QEMU and the Android 10 donor linker/libc. Binder-driver IPC, cross-process framework compatibility, HAL operation, namespaces and phone boot remain untested.\n';
  fs.writeFileSync(path.join(reports, 'summary.md'), summary);
  if (!passed && !buildOnly) process.exitCode = 1;
}

main().catch(error => {
  const reports = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../binder-reports');
  fs.mkdirSync(reports, { recursive: true });
  fs.writeFileSync(path.join(reports, 'error.txt'), error.stack ?? error.message);
  console.error(error.stack);
  process.exitCode = 1;
});
