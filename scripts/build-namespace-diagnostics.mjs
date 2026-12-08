import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { execFileSync } from 'node:child_process';
import { runtimeRoot, verifiedRuntimeInputs } from './prepare-runtime-inputs.mjs';
import { parseReadelf } from './native-audit.mjs';
import { fileHash } from './cache.mjs';

export async function buildNamespaceDiagnostics() {
  const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
  const source = await verifiedRuntimeInputs();
  const sdk = process.env.ANDROID_HOME ?? '/usr/local/lib/android/sdk';
  const ndkRoot = path.join(sdk, 'ndk');
  const ndk = [process.env.ANDROID_NDK_LATEST_HOME, process.env.ANDROID_NDK_HOME,
    ...(fs.existsSync(ndkRoot) ? fs.readdirSync(ndkRoot).sort((a, b) => b.localeCompare(a, undefined, { numeric: true }))
      .map(name => path.join(ndkRoot, name)) : [])].filter(Boolean)
    .find(directory => fs.existsSync(path.join(directory, 'toolchains/llvm/prebuilt/linux-x86_64/bin/clang++')));
  if (!ndk) throw new Error('Android NDK not found');
  const compiler = path.join(ndk, 'toolchains/llvm/prebuilt/linux-x86_64/bin/clang++');
  const reports = path.join(project, 'namespace-reports');
  const results = [];
  for (const [abi, target, directory] of [
    ['ELF32-machine40', 'armv7a-linux-androideabi29', 'lib'], ['ELF64-machine183', 'aarch64-linux-android29', 'lib64'],
  ]) {
    const output = path.join(reports, directory);
    fs.mkdirSync(output, { recursive: true });
    const vayu = path.join(runtimeRoot, 'vayu', directory);
    const vndk = path.join(runtimeRoot, 'vndk30', directory);
    const unwind = path.join(project, 'unwind-input', directory);
    const privateApi = source.binderDependencies.find(item => item.abi === abi).libraries.find(item => item.name === 'libdl_android.so');
    const api = path.resolve(runtimeRoot, privateApi.path);
    if (!api.startsWith(`${runtimeRoot}/`) || await fileHash(api) !== privateApi.sha256) throw new Error('Namespace API checksum differs');
    const inventory = parseReadelf(execFileSync('readelf', ['--wide', '--dynamic', '--dyn-syms', api], { encoding: 'utf8' }));
    for (const symbol of ['android_create_namespace', 'android_link_namespaces']) {
      if (!inventory.exports.includes(symbol)) throw new Error(`Namespace API export missing: ${symbol}`);
    }
    const common = ['-target', target, '-fPIC', '-funwind-tables', '-fno-inline', '-nostdlib++', '-unwindlib=none'];
    execFileSync(compiler, [...common, '-fno-exceptions', '-fno-rtti', path.join(project, 'tests/namespace-runtime.cpp'),
      '-ldl', '-Wl,-z,now', '-o', path.join(output, 'namespace-test')]);
    execFileSync(compiler, [...common, '-shared', '-fno-exceptions', '-fno-rtti', '-Dmain=vayu_namespace_binder',
      path.join(project, 'tests/binder-runtime.cpp'), `-L${vayu}`, `-L${vndk}`, `-L${unwind}`,
      '-Wl,--no-as-needed', '-l:libbinder_ndk.so',
      '-Wl,-soname,libvayu_namespace_binder.so', '-Wl,-z,now', '-o', path.join(output, 'libvayu_namespace_binder.so')]);
    execFileSync(compiler, [...common, '-shared', '-fexceptions', '-frtti', '-Dmain=vayu_namespace_unwind',
      path.join(project, 'tests/unwind-runtime.cpp'), `-L${unwind}`, `-L${vndk}`,
      // Keep the harness's own EHABI calls bound to the verified bridge. The
      // patched libc++ is still required to load the bridge transitively by
      // namespace-test before this DSO is opened; this direct edge prevents
      // the harness DSO's unresolved _Unwind_Resume from being resolved via
      // an unrelated global lookup scope on ARM32.
      '-Wl,--no-as-needed',
      '-l:libvayu_unwind_compat.so', '-l:libc++.so', '-lvayu_throw_test',
      '-Wl,-soname,libvayu_namespace_unwind.so', '-Wl,-z,now', '-o', path.join(output, 'libvayu_namespace_unwind.so')]);
    const files = [];
    let unwindHarnessBridgeExplicit = false;
    for (const name of ['namespace-test', 'libvayu_namespace_binder.so', 'libvayu_namespace_unwind.so']) {
      const filename = path.join(output, name);
      if (name === 'libvayu_namespace_unwind.so' && process.env.PATCH_CXX_UNWIND === 'true') {
        const elf = parseReadelf(execFileSync('readelf', ['--wide', '--dynamic', filename], { encoding: 'utf8' }));
        if (!elf.needed.includes('libvayu_unwind_compat.so')) throw new Error('Namespace unwind harness must link the verified unwind bridge');
        unwindHarnessBridgeExplicit = true;
      }
      files.push({ path: `${directory}/${name}`, sha256: await fileHash(filename) });
    }
    results.push({ abi, privateApiSource: privateApi, unwindHarnessBridgeExplicit, files });
  }
  fs.writeFileSync(path.join(reports, 'namespace-build.json'), JSON.stringify({ schema: 1, source: source.source,
    results, namespaceValidated: false, deviceBootTested: false }, null, 2));
  return { root: reports, results };
}
