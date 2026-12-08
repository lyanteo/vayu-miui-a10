import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { execFileSync, spawnSync } from 'node:child_process';
import { runtimeRoot, verifiedRuntimeInputs } from './prepare-runtime-inputs.mjs';
import { fileHash } from './cache.mjs';
import { parseReadelf } from './native-audit.mjs';
import { buildNamespaceDiagnostics } from './build-namespace-diagnostics.mjs';
import { prepareNamespaceDirectory } from './namespace-layout.mjs';
import { frameworkRoot, verifiedFrameworkInputs } from './prepare-framework-inputs.mjs';
import { patchCxxUnwind } from './runtime-unwind-patch.mjs';

const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const output = path.join(project, 'native-runtime-reports');

async function main() {
  const source = await verifiedRuntimeInputs();
  const input = path.join(project, 'unwind-input');
  const report = JSON.parse(fs.readFileSync(path.join(input, 'unwind-build.json')));
  const includeBinder = process.env.INCLUDE_BINDER === 'true';
  const includeNamespace = process.env.INCLUDE_NAMESPACE === 'true';
  const patchCxx = process.env.PATCH_CXX_UNWIND === 'true';
  if (patchCxx && !includeNamespace) throw new Error('Patched C++ runtime requires isolated namespace controls');
  if (includeNamespace && !includeBinder) throw new Error('Namespace diagnostics require Binder runtime inputs');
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
  const namespaceBuild = includeNamespace ? await buildNamespaceDiagnostics() : null;
  if (namespaceBuild) fs.copyFileSync(path.join(namespaceBuild.root, 'namespace-build.json'), path.join(output, 'namespace-build.json'));
  const framework = includeNamespace ? await verifiedFrameworkInputs() : null;
  const namespaceResults = [];
  const cxxPatches = [];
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
    let cxx = path.join(runtimeRoot, 'vndk30', directory, 'libc++.so');
    if (patchCxx) {
      const patched = path.join(output, 'cxx-patched', directory, 'libc++.so');
      cxxPatches.push(await patchCxxUnwind(cxx, bridge, patched, abi));
      fs.writeFileSync(`${patched}.audit.txt`, execFileSync('readelf',
        ['--wide', '--program-headers', '--dynamic', '--unwind', patched], { encoding: 'utf8' }));
      cxx = patched;
    }
    await copy(cxx, `${directory}/libc++.so`, abi);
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
        if (patchCxx && dependency.name === 'libc++.so') {
          if (dependency.sha256 !== cxxPatches.at(-1).originalSha256) throw new Error('Binder C++ source differs from patched runtime source');
          continue;
        }
        const filename = path.resolve(runtimeRoot, dependency.path);
        if (!filename.startsWith(`${runtimeRoot}/`) || await fileHash(filename) !== dependency.sha256) {
          throw new Error(`Binder dependency checksum differs: ${dependency.name}`);
        }
        await copy(filename, `${directory}/${dependency.name}`, abi);
      }
    }
    if (includeNamespace) {
      const result = namespaceBuild.results.find(item => item.abi === abi);
      for (const entry of result.files) {
        const filename = path.join(namespaceBuild.root, entry.path);
        if (await fileHash(filename) !== entry.sha256) throw new Error('Namespace diagnostic checksum differs');
        await copy(filename, entry.path, abi, entry.path.endsWith('/namespace-test'));
      }
      const frameworkFiles = framework.files.filter(item => item.abi === abi);
      for (const entry of frameworkFiles) {
        await copy(path.join(frameworkRoot, entry.path), `${directory}/framework/${path.basename(entry.path)}`, abi);
      }
      const abiRoot = path.join(staging, directory);
      const isolated = await prepareNamespaceDirectory(abiRoot, entries.filter(item => item.abi === abi && item.path.split('/').length === 2)
        .map(item => path.basename(item.path)));
      try {
        let cxxNegativeControlPassed = null;
        if (patchCxx) {
          const isolatedCxx = path.join(isolated, 'libc++.so');
          const patchedBytes = fs.readFileSync(isolatedCxx);
          try {
            fs.copyFileSync(path.join(runtimeRoot, 'vndk30', directory, 'libc++.so'), isolatedCxx);
            const negative = spawnSync(directory === 'lib' ? 'qemu-arm' : 'qemu-aarch64',
              ['-E', `LD_LIBRARY_PATH=${path.join(abiRoot, 'framework')}:${abiRoot}`, path.join(abiRoot, linker), path.join(abiRoot, 'namespace-test'),
                isolated, path.join(abiRoot, 'framework/liblog.so'), 'negative-cxx'],
              { encoding: 'utf8', timeout: 60000, maxBuffer: 2 * 1024 * 1024 });
            const negativeLog = `${negative.stdout ?? ''}${negative.stderr ?? ''}`;
            fs.writeFileSync(path.join(output, `${directory}-cxx-negative-qemu.txt`), negativeLog);
            cxxNegativeControlPassed = negative.status === 0 && negativeLog.includes('Unpatched C++ runtime correctly rejected before bridge load');
          } finally { fs.writeFileSync(isolatedCxx, patchedBytes); }
        }
        const run = spawnSync(directory === 'lib' ? 'qemu-arm' : 'qemu-aarch64',
          ['-E', `LD_LIBRARY_PATH=${path.join(abiRoot, 'framework')}:${abiRoot}`, path.join(abiRoot, linker), path.join(abiRoot, 'namespace-test'),
            isolated, path.join(abiRoot, 'framework/liblog.so'), patchCxx ? 'link-only-cxx' : 'link-only'],
          { encoding: 'utf8', timeout: 60000, maxBuffer: 2 * 1024 * 1024 });
        const log = `${run.stdout ?? ''}${run.stderr ?? ''}${run.error ? `\n${run.error.message}` : ''}`;
        fs.writeFileSync(path.join(output, `${directory}-namespace-qemu.txt`), log);
        const passed = run.status === 0 && log.includes('Namespace isolation, negative controls and unwind passed')
          && (!patchCxx || cxxNegativeControlPassed && log.includes('C++ runtime transitive unwind dependency loaded before diagnostics'));
        namespaceResults.push({ abi, passed, exit: run.status, signal: run.signal, binderParcelExecuted: false, cxxNegativeControlPassed });
        console.log(`${abi} namespace: ${passed ? 'passed' : 'failed'}\n${log}`);
      } finally { fs.rmSync(isolated, { recursive: true, force: true }); }
    }
    tests.push({ abi, directory, linker: `${directory}/${linker}`, control: `${directory}/control`,
      executable: `${directory}/unwind-test`, qemuControlPassed: result.controlPassed,
      qemuExceptionPassed: result.emulationPassed });
  }
  const manifest = { schema: 1, purpose: 'Native userspace exception diagnostics; no partition access',
    source: source.source, unwindRun: process.env.UNWIND_RUN_ID, files: entries, tests,
    qemuTestsPassed: report.emulatorTestsPassed, binderTestsIncluded: includeBinder,
    namespaceTestsIncluded: includeNamespace, namespaceQemuResults: namespaceResults, nativeTestsPassed: false,
    frameworkDependencies: framework?.files, cxxUnwindDependencyPatched: patchCxx, cxxPatches,
    installedInRom: false, deviceBootTested: false };
  fs.writeFileSync(path.join(staging, 'manifest.json'), JSON.stringify(manifest, null, 2));
  if (patchCxx) {
    fs.writeFileSync(path.join(output, 'cxx-unwind-patches.json'), JSON.stringify({ schema: 1, source: source.source,
      patches: cxxPatches, namespaceQemuResults: namespaceResults, scope: 'diagnostic-file-copy-only',
      nativeTestsPassed: false, installedInRom: false, readyToPackage: false }, null, 2));
  }
  if (includeNamespace) {
    fs.writeFileSync(path.join(output, 'namespace-execution.json'), JSON.stringify({ schema: 1,
      results: namespaceResults, qemuIsolationTestsPassed: namespaceResults.every(item => item.passed),
      binderDriverIpcTested: false, fullRomNamespaceValidated: false, readyToPackage: false }, null, 2));
    if (!namespaceResults.every(item => item.passed)) throw new Error('Namespace QEMU controls failed; native bundle not published');
  }
  const bundle = path.join(output, 'native-runtime.tar.gz');
  execFileSync('tar', ['-czf', bundle, '-C', output, 'native-runtime']);
  const bytes = fs.statSync(bundle).size;
  if (bytes > 8 * 1024 * 1024) throw new Error('Native test bundle exceeds small-download limit');
  fs.writeFileSync(path.join(output, 'bundle.json'), JSON.stringify({ schema: 1, bytes,
    sha256: await fileHash(bundle), filename: path.basename(bundle), unwindRun: manifest.unwindRun }, null, 2));
  fs.writeFileSync(path.join(output, 'summary.md'), '# Native userspace diagnostic bundle\n\n'
    + `Prepared ${entries.length} ABI-checked files (${bytes} compressed bytes) from unwind run ${manifest.unwindRun}.\n\n`
    + `Includes the original Android 10 donor linker/libc and vayu libc++, controls and candidate exception tests for both ABIs.${includeBinder ? ' Also includes local Binder/Parcel tests and their verified dependencies; no service is registered or contacted.' : ''}${includeNamespace ? ' Isolated namespace load, negative controls and unwind passed QEMU; native namespace Parcel execution is still pending.' : ''} No native test of this bundle or device boot has yet been performed.\n`);
  fs.rmSync(staging, { recursive: true, force: true });
  if (patchCxx) {
    fs.rmSync(path.join(output, 'cxx-patched'), { recursive: true, force: true });
  }
}

main().catch(error => {
  fs.mkdirSync(output, { recursive: true });
  fs.rmSync(path.join(output, 'native-runtime'), { recursive: true, force: true });
  // Keep patched ELF copies and their audits in the small failure artifact. They
  // are needed to compare a loader crash with the successful unpatched bundle.
  fs.writeFileSync(path.join(output, 'failure-diagnostics.json'), JSON.stringify({
    schema: 1, error: error.stack ?? error.message,
    patchedCxxDirectory: fs.existsSync(path.join(output, 'cxx-patched')) ? 'cxx-patched' : null,
    namespaceReports: fs.existsSync(path.join(output, 'namespace-reports')) ? 'namespace-reports' : null,
    installedInRom: false, deviceBootTested: false,
  }, null, 2));
  fs.writeFileSync(path.join(output, 'error.txt'), error.stack ?? error.message);
  console.error(error.stack);
  process.exitCode = 1;
});
