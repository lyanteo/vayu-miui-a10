import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { execFileSync, spawnSync } from 'node:child_process';
import { runtimeRoot, verifiedRuntimeInputs } from './prepare-runtime-inputs.mjs';
import { fileHash } from './cache.mjs';

async function main() {
  const source = await verifiedRuntimeInputs();
  const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
  const unwind = path.join(project, 'unwind-input');
  const metadata = JSON.parse(fs.readFileSync(path.join(unwind, 'unwind-build.json')));
  if (metadata.emulatorTestsPassed !== true) throw new Error('Successful Android 10 unwind execution tests required');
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
    const executable = path.join(output, 'binder-test');
    execFileSync(compiler, ['-target', target, '-nostdlib++', '-unwindlib=none', '-fno-exceptions', '-fno-rtti',
      path.join(project, 'tests/binder-runtime.cpp'), `-L${vayu}`, `-L${vndk}`, `-L${shim}`,
      '-Wl,--no-as-needed', '-lvayu_unwind_compat', '-l:libbinder_ndk.so', '-Wl,-z,now', '-o', executable]);
    const search = [output, shim, vayu, vndk, path.join(runtimeRoot, 'donor', directory)].join(':');
    fs.chmodSync(path.join(runtimeRoot, 'donor/bin', linker), 0o755);
    const run = spawnSync(qemu, ['-E', `LD_LIBRARY_PATH=${search}`, path.join(runtimeRoot, 'donor/bin', linker), executable],
      { encoding: 'utf8', timeout: 60000, maxBuffer: 4 * 1024 * 1024 });
    const log = `${run.stdout ?? ''}${run.stderr ?? ''}`;
    fs.writeFileSync(path.join(output, 'emulation.txt'), log);
    const passed = run.status === 0 && log.includes('VINTF stability marking and destruction passed');
    results.push({ abi, binderSourceSha256: await fileHash(path.join(vayu, 'libbinder_ndk.so')),
      emulationPassed: passed, exit: run.status, signal: run.signal });
    console.log(`${abi}: ${passed ? 'passed' : 'failed'}\n${log}`);
  }
  const passed = results.every(item => item.emulationPassed);
  fs.writeFileSync(path.join(reports, 'binder-execution.json'), JSON.stringify({ schema: 1, source: source.source,
    donorRuntime: 'Android 10 linker/libc with selected vayu VNDK 30, liblog and libbinder_ndk',
    localBinderTestsPassed: passed, binderDriverIpcTested: false, frameworkHalTested: false,
    installedInRom: false, deviceBootTested: false, results }, null, 2));
  const summary = '# Stock vayu Binder NDK on Android 10\n\n'
    + results.map(item => `- ${item.abi}: local construction, VINTF stability marking and destruction ${item.emulationPassed ? 'passed' : 'failed'}.`).join('\n')
    + '\n\nThis executes original Binder code using QEMU and the Android 10 donor linker/libc. Binder-driver IPC, cross-process framework compatibility, HAL operation, namespaces and phone boot remain untested.\n';
  fs.writeFileSync(path.join(reports, 'summary.md'), summary);
  if (!passed) process.exitCode = 1;
}

main().catch(error => {
  const reports = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../binder-reports');
  fs.mkdirSync(reports, { recursive: true });
  fs.writeFileSync(path.join(reports, 'error.txt'), error.stack ?? error.message);
  console.error(error.stack);
  process.exitCode = 1;
});
