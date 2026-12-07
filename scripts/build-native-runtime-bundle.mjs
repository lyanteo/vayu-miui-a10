import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { execFileSync } from 'node:child_process';
import { runtimeRoot, verifiedRuntimeInputs } from './prepare-runtime-inputs.mjs';
import { fileHash } from './cache.mjs';
import { parseReadelf } from './native-audit.mjs';

const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const output = path.join(project, 'native-runtime-reports');

async function main() {
  const source = await verifiedRuntimeInputs();
  const input = path.join(project, 'unwind-input');
  const report = JSON.parse(fs.readFileSync(path.join(input, 'unwind-build.json')));
  const includeBinder = process.env.INCLUDE_BINDER === 'true';
  const binderRoot = path.join(project, 'binder-reports');
  const binderReport = includeBinder ? JSON.parse(fs.readFileSync(path.join(binderRoot, 'binder-execution.json'))) : null;
  if (report.schema !== 1 || report.results?.length !== 2) throw new Error('Both unwind ABI reports are required');
  for (const role of ['base', 'donor']) {
    if (report.source?.[role]?.md5 !== source.source[role].md5
      || report.source[role].version !== source.source[role].version) throw new Error('Unwind ROM sources differ');
  }
  fs.mkdirSync(output, { recursive: true });
  const staging = path.join(output, 'native-runtime');
  fs.mkdirSync(staging);
  const entries = [];
  const tests = [];
  async function copy(filename, destination, abi, executable = false) {
    if (!fs.lstatSync(filename).isFile()) throw new Error('Regular runtime files required');
    const existing = entries.find(item => item.path === destination);
    if (existing) {
      if (existing.sha256 !== await fileHash(filename)) throw new Error(`Conflicting native runtime provider: ${destination}`);
      return;
    }
    const header = fs.readFileSync(filename).subarray(0, 20);
    const wide = abi === 'ELF64-machine183';
    if (header.length !== 20 || header.subarray(0, 4).toString('hex') !== '7f454c46'
      || header[5] !== 1 || header[4] !== (wide ? 2 : 1)
      || header.readUInt16LE(18) !== (wide ? 183 : 40)) throw new Error(`ELF ABI mismatch: ${destination}`);
    const target = path.join(staging, destination);
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.copyFileSync(filename, target);
    fs.chmodSync(target, executable ? 0o755 : 0o644);
    entries.push({ path: destination, abi, executable, bytes: fs.statSync(target).size, sha256: await fileHash(target) });
  }
  for (const [abi, directory, linker] of [
    ['ELF32-machine40', 'lib', 'linker'], ['ELF64-machine183', 'lib64', 'linker64'],
  ]) {
    const matches = report.results.filter(item => item.abi === abi);
    if (matches.length !== 1 || matches[0].library !== `${directory}/libvayu_unwind_compat.so`) {
      throw new Error(`Unwind report does not identify exactly one ${abi} library`);
    }
    const result = matches[0];
    const bridge = path.join(input, result.library);
    if (await fileHash(bridge) !== result.librarySha256) throw new Error('Unwind bridge checksum differs');
    const elf = parseReadelf(execFileSync('readelf', ['--wide', '--dynamic', '--dyn-syms', bridge], { encoding: 'utf8' }));
    if (!result.requiredByStockVndkCxx?.length || result.requiredByStockVndkCxx.some(name =>
      !elf.versionedExports.some(item => item.name === name && item.version === 'LIBC_R'))) {
      throw new Error(`Required unwind exports absent for ${abi}`);
    }
    await copy(bridge, `${directory}/libvayu_unwind_compat.so`, abi);
    await copy(path.join(input, directory, 'libvayu_throw_test.so'), `${directory}/libvayu_throw_test.so`, abi);
    for (const name of ['control', 'unwind-test']) await copy(path.join(input, directory, name), `${directory}/${name}`, abi, true);
    await copy(path.join(runtimeRoot, 'vndk30', directory, 'libc++.so'), `${directory}/libc++.so`, abi);
    for (const name of ['libc.so', 'libdl.so', 'libm.so']) {
      await copy(path.join(runtimeRoot, 'donor', directory, name), `${directory}/${name}`, abi);
    }
    await copy(path.join(runtimeRoot, 'donor/bin', linker), `${directory}/${linker}`, abi, true);
    if (includeBinder) {
      const binder = binderReport.results.filter(item => item.abi === abi);
      if (binder.length !== 1 || binderReport.builtOnly !== true || binder[0].executionStage !== 'built-only'
        || binderReport.unwindRun !== process.env.UNWIND_RUN_ID) throw new Error('Fresh native Binder build required');
      for (const role of ['base', 'donor']) {
        if (binderReport.source[role].md5 !== source.source[role].md5) throw new Error('Binder ROM sources differ');
      }
      const executable = path.join(binderRoot, directory, 'binder-test');
      if (await fileHash(executable) !== binder[0].executableSha256) throw new Error('Binder executable checksum differs');
      await copy(executable, `${directory}/binder-test`, abi, true);
      const dependencies = source.binderDependencies?.find(item => item.abi === abi)?.libraries;
      if (!dependencies?.length) throw new Error('Verified transitive Binder sources required');
      for (const dependency of dependencies) {
        // ld-android.so is provided by the running donor linker itself.
        if (dependency.name === 'ld-android.so') continue;
        const filename = path.resolve(runtimeRoot, dependency.path);
        if (!filename.startsWith(`${runtimeRoot}/`) || await fileHash(filename) !== dependency.sha256) {
          throw new Error(`Binder dependency checksum differs: ${dependency.name}`);
        }
        await copy(filename, `${directory}/${dependency.name}`, abi);
      }
    }
    tests.push({ abi, directory, linker: `${directory}/${linker}`, control: `${directory}/control`,
      executable: `${directory}/unwind-test`, qemuControlPassed: result.controlPassed,
      qemuExceptionPassed: result.emulationPassed });
  }
  const manifest = { schema: 1, purpose: 'Native userspace exception diagnostics; no partition access',
    source: source.source, unwindRun: process.env.UNWIND_RUN_ID, files: entries, tests,
    qemuTestsPassed: report.emulatorTestsPassed, binderTestsIncluded: includeBinder, nativeTestsPassed: false,
    installedInRom: false, deviceBootTested: false };
  fs.writeFileSync(path.join(staging, 'manifest.json'), JSON.stringify(manifest, null, 2));
  const bundle = path.join(output, 'native-runtime.tar.gz');
  execFileSync('tar', ['-czf', bundle, '-C', output, 'native-runtime']);
  const bytes = fs.statSync(bundle).size;
  if (bytes > 8 * 1024 * 1024) throw new Error('Native test bundle exceeds small-download limit');
  fs.writeFileSync(path.join(output, 'bundle.json'), JSON.stringify({ schema: 1, bytes,
    sha256: await fileHash(bundle), filename: path.basename(bundle), unwindRun: manifest.unwindRun }, null, 2));
  fs.writeFileSync(path.join(output, 'summary.md'), '# Native userspace diagnostic bundle\n\n'
    + `Prepared ${entries.length} ABI-checked files (${bytes} compressed bytes) from unwind run ${manifest.unwindRun}.\n\n`
    + `Includes the original Android 10 donor linker/libc and vayu libc++, controls and candidate exception tests for both ABIs.${includeBinder ? ' Also includes local Binder/Parcel tests and their verified dependencies; no service is registered or contacted.' : ''} No native test of this bundle or device boot has yet been performed.\n`);
  fs.rmSync(staging, { recursive: true, force: true });
}

main().catch(error => {
  fs.mkdirSync(output, { recursive: true });
  fs.writeFileSync(path.join(output, 'error.txt'), error.stack ?? error.message);
  console.error(error.stack);
  process.exitCode = 1;
});
