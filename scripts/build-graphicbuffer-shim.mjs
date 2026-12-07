import * as fs from 'node:fs';
import * as path from 'node:path';
import { tmpdir } from 'node:os';
import { execFileSync } from 'node:child_process';
import { gunzipSync } from 'node:zlib';
import { fileURLToPath } from 'node:url';

const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const source = path.join(project, 'compat/graphicbuffer-lock.cpp');
const reports = path.join(project, 'shim-reports');
const work = fs.mkdtempSync(path.join(tmpdir(), 'vayu-shim-'));
const legacy = '_ZN7android13GraphicBuffer4lockEjPPv';
const modern = '_ZN7android13GraphicBuffer4lockEjPPvPiS3_';
const baseline = JSON.parse(gunzipSync(fs.readFileSync(path.join(project, 'native-input/linker-inventory.json.gz'))));
if (baseline.symbolParser !== 2) throw new Error('Corrected native symbol inventory required');
const sdk = process.env.ANDROID_HOME ?? '/usr/local/lib/android/sdk';
const ndkRoot = path.join(sdk, 'ndk');
const ndk = [process.env.ANDROID_NDK_LATEST_HOME, process.env.ANDROID_NDK_HOME,
  ...(fs.existsSync(ndkRoot) ? fs.readdirSync(ndkRoot) : [])
    .sort((a, b) => b.localeCompare(a, undefined, { numeric: true })).map(name => path.join(ndkRoot, name))]
  .filter(Boolean).find(directory => fs.existsSync(path.join(directory, 'toolchains/llvm/prebuilt/linux-x86_64/bin/clang++')));
if (!ndk) throw new Error('Android NDK clang++ not found on the runner');
const tools = path.join(ndk, 'toolchains/llvm/prebuilt/linux-x86_64/bin');
try {
  fs.mkdirSync(reports, { recursive: true });
  const test = path.join(work, 'host-test');
  execFileSync('g++', ['-std=c++17', '-Wall', '-Wextra', '-Werror', source,
    path.join(project, 'tests/graphicbuffer-lock.cpp'), '-o', test]);
  execFileSync(test);
  // The temporary stub establishes DT_NEEDED=libui.so while linking. It is
  // never published; the real target symbol is checked in the stock inventory.
  const stub = path.join(work, 'libui-stub.cpp');
  fs.writeFileSync(stub, `extern "C" int f(void*, unsigned int, void**, int*, int*) asm("${modern}");\nint f(void*, unsigned int, void**, int*, int*) { return -22; }\n`);
  const builds = [];
  for (const [abi, target, folder] of [
    ['ELF32-machine40', 'armv7a-linux-androideabi29', 'armeabi-v7a'],
    ['ELF64-machine183', 'aarch64-linux-android29', 'arm64-v8a'],
  ]) {
    const providers = baseline.donorSystem.filter(item => item.abi === abi && item.soname === 'libui.so'
      && item.versionedExports.some(definition => definition.name === modern && definition.default));
    if (!providers.length) throw new Error(`Stock donor libui target overload missing for ${abi}`);
    const output = path.join(reports, folder);
    const temporary = path.join(work, folder);
    fs.mkdirSync(output, { recursive: true });
    fs.mkdirSync(temporary);
    const common = ['-target', target, '-fPIC', '-shared', '-nostdlib', '-fno-exceptions', '-fno-rtti',
      '-Wl,--build-id=sha1', '-Wl,-z,relro', '-Wl,-z,now'];
    const compiler = path.join(tools, 'clang++');
    execFileSync(compiler, [...common, stub, '-Wl,-soname,libui.so', '-o', path.join(temporary, 'libui.so')]);
    const library = path.join(output, 'libvayu_graphicbuffer_compat.so');
    execFileSync(compiler, [...common, source, '-Wl,-soname,libvayu_graphicbuffer_compat.so',
      '-Wl,--no-undefined', `-L${temporary}`, '-lui', '-o', library]);
    const symbols = execFileSync(path.join(tools, 'llvm-readelf'), ['--wide', '--dynamic', '--dyn-syms', library], { encoding: 'utf8' });
    if (!symbols.includes('Shared library: [libui.so]') || !symbols.includes(legacy) || !symbols.includes(modern)) {
      throw new Error(`Unexpected shim dynamic metadata for ${abi}`);
    }
    fs.writeFileSync(path.join(output, 'elf.txt'), symbols);
    builds.push({ abi, target, providers: providers.map(item => item.path),
      library: path.relative(reports, library), offeredSymbol: legacy, requiredSymbol: modern });
  }
  fs.writeFileSync(path.join(reports, 'shim-build.json'), JSON.stringify({ source: baseline.source,
    nativeRun: process.env.NATIVE_RUN_ID, hostForwardingTest: 'passed',
    deviceTested: false, installedInRom: false, builds }, null, 2));
  const summary = '# GraphicBuffer legacy lock candidate bridge\n\n'
    + 'ARM32 and ARM64 API 29 libraries built. A host mock test confirms argument forwarding, optional null outputs, output pointer handling and unchanged error returns. The target overload exists in the selected Android 10 donor libui inventories.\n\n'
    + 'This bridge targets only the legacy GraphicBuffer::lock symbol used by libalRnBRT_GL_GBWRAPPER.so. It has not been attached to that vendor library or installed into a ROM. Runtime object layout, linker namespace, graphics operations and device behavior remain untested. It does not resolve the other VNDK, binder, SELinux or HAL differences.\n';
  fs.writeFileSync(path.join(reports, 'summary.md'), summary);
  console.log(summary);
} finally { fs.rmSync(work, { recursive: true, force: true }); }
