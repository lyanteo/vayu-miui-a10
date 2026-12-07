import * as fs from 'node:fs';
import { executableLinkerCopy } from './runtime-linker.mjs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileHash } from './cache.mjs';
import { mediaConstants } from './media-constants.mjs';
import { runtimeRoot, verifiedRuntimeInputs } from './prepare-runtime-inputs.mjs';
import { parseReadelf } from './native-audit.mjs';

async function main() {
  const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
  const source = await verifiedRuntimeInputs();
  const report = JSON.parse(fs.readFileSync(path.join(project, 'runtime-input/runtime-scenarios.json')));
  for (const role of ['base', 'donor']) {
    if (report.source[role] !== source.source[role].version) throw new Error('Media report ROM versions differ from runtime source');
  }
  const scenario = report.scenarios.find(item => item.name === 'graphics-overlay-vndk30-vayu-liblog');
  if (!scenario) throw new Error('Original pre-media runtime scenario required');
  const names = scenario.symbolGaps
    .filter(item => item.abi === 'ELF32-machine40' && item.name.includes('MEDIA_MIMETYPE') && !item.version)
    .map(item => item.name);
  if (names.length !== 10 || new Set(names).size !== names.length) throw new Error('Expected ten distinct ARM32 MIME gaps');
  const original = path.join(runtimeRoot, 'vayu/lib/libstagefright.so');
  const constants = mediaConstants(fs.readFileSync(original), names);
  const sdk = process.env.ANDROID_HOME ?? '/usr/local/lib/android/sdk';
  const ndkRoot = path.join(sdk, 'ndk');
  const ndk = [process.env.ANDROID_NDK_LATEST_HOME, process.env.ANDROID_NDK_HOME,
    ...(fs.existsSync(ndkRoot) ? fs.readdirSync(ndkRoot).sort((a, b) => b.localeCompare(a, undefined, { numeric: true }))
      .map(name => path.join(ndkRoot, name)) : [])].filter(Boolean)
    .find(directory => fs.existsSync(path.join(directory, 'toolchains/llvm/prebuilt/linux-x86_64/bin/clang++')));
  if (!ndk) throw new Error('Android NDK not found');
  const compiler = path.join(ndk, 'toolchains/llvm/prebuilt/linux-x86_64/bin/clang++');
  const output = path.join(project, 'media-reports');
  fs.mkdirSync(output, { recursive: true });
  const cpp = path.join(output, 'media-constants.cpp');
  const definitions = constants.map((item, index) =>
    `const char* media_${index} asm(${JSON.stringify(item.name)}) = ${JSON.stringify(item.value)};`).join('\n');
  fs.writeFileSync(cpp, `// Values read from checked stock ELF R_ARM_RELATIVE data pointers.\nextern "C" {\n${definitions}\n}\n`);
  const library = path.join(output, 'libvayu_media_compat.so');
  execFileSync(compiler, ['-target', 'armv7a-linux-androideabi29', '-fPIC', '-shared', '-nostdlib',
    '-fno-exceptions', '-fno-rtti', cpp, '-Wl,-soname,libvayu_media_compat.so', '-Wl,--no-undefined',
    '-Wl,-z,relro', '-Wl,-z,now', '-o', library]);
  const elfText = execFileSync('readelf', ['--wide', '--dynamic', '--dyn-syms', library], { encoding: 'utf8' });
  const elf = parseReadelf(elfText);
  if (elf.imports.length || names.some(name => !elf.exports.includes(name))) throw new Error('MIME bridge has unexpected ELF symbols');
  const declarations = constants.map((item, index) => `extern "C" const char* media_${index} asm(${JSON.stringify(item.name)});`).join('\n');
  const checks = constants.map((item, index) => `if (!media_${index} || strcmp(media_${index}, ${JSON.stringify(item.value)})) return ${index + 1};`).join('\n');
  const test = path.join(output, 'media-test.cpp');
  fs.writeFileSync(test, `#include <stdio.h>\n#include <string.h>\n${declarations}\nint main() {\n${checks}\nputs("All ten ARM32 MIME pointers and values passed");\nreturn 0;\n}\n`);
  const executable = path.join(output, 'media-test');
  execFileSync(compiler, ['-target', 'armv7a-linux-androideabi29', '-nostdlib++', '-unwindlib=none',
    '-fno-exceptions', '-fno-rtti', test, `-L${output}`, '-lvayu_media_compat', '-o', executable]);
  const search = [output, path.join(runtimeRoot, 'donor/lib')].join(':');
  const stockLinker = await executableLinkerCopy(path.join(runtimeRoot, 'donor/bin/linker'));
  const run = spawnSync('qemu-arm', ['-E', `LD_LIBRARY_PATH=${search}`, stockLinker, executable],
    { encoding: 'utf8', timeout: 60000, maxBuffer: 1024 * 1024 });
  const log = `${run.stdout ?? ''}${run.stderr ?? ''}`;
  const passed = run.status === 0 && log.includes('All ten ARM32 MIME pointers and values passed');
  fs.writeFileSync(path.join(output, 'elf.txt'), elfText);
  fs.writeFileSync(path.join(output, 'emulation.txt'), log);
  fs.writeFileSync(path.join(output, 'media-build.json'), JSON.stringify({ schema: 1, source: source.source,
    sourcePath: '/vayu/system/lib/libstagefright.so', sourceSha256: await fileHash(original), constants,
    librarySha256: await fileHash(library), emulatorTestPassed: passed, installedInRom: false,
    deviceBootTested: false }, null, 2));
  const summary = '# ARM32 media data bridge\n\n'
    + `Ten data pointer values were read from stock vayu libstagefright after checking symbol type/size and relative relocations. Android 10 linker/libc execution test: ${passed ? 'passed' : 'failed'}.\n\n`
    + 'The bridge is built but has not been attached to vendor libstagefright_omx.so or installed into a ROM. Codec behavior and phone hardware remain untested.\n';
  fs.writeFileSync(path.join(output, 'summary.md'), summary);
  console.log(summary + log);
  if (!passed) process.exitCode = 1;
}

main().catch(error => {
  const reports = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../media-reports');
  fs.mkdirSync(reports, { recursive: true });
  fs.writeFileSync(path.join(reports, 'error.txt'), error.stack ?? error.message);
  console.error(error.stack);
  process.exitCode = 1;
});
