import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileHash } from './cache.mjs';
import { parseReadelf, files } from './native-audit.mjs';
import { runtimeRoot, verifiedRuntimeInputs } from './prepare-runtime-inputs.mjs';
import { vintfRoot, verifiedVintfInputs } from './prepare-vintf-inputs.mjs';
import { executableLinkerCopy } from './runtime-linker.mjs';

const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const output = path.join(project, 'vintf-parser-reports');

async function main() {
  const runtime = await verifiedRuntimeInputs();
  const vintf = await verifiedVintfInputs();
  const config = path.join(project, 'native-input/configuration');
  const inventory = JSON.parse(fs.readFileSync(path.join(project, 'native-input/inventory.json')));
  if (inventory.source.donor !== runtime.source.donor.version || inventory.source.base !== runtime.source.base.version) throw new Error('VINTF configuration source differs');
  const sdk = process.env.ANDROID_HOME ?? '/usr/local/lib/android/sdk';
  const ndkRoot = path.join(sdk, 'ndk');
  const ndk = [process.env.ANDROID_NDK_LATEST_HOME, process.env.ANDROID_NDK_HOME,
    ...(fs.existsSync(ndkRoot) ? fs.readdirSync(ndkRoot).sort((a, b) => b.localeCompare(a, undefined, { numeric: true }))
      .map(name => path.join(ndkRoot, name)) : [])].filter(Boolean)
    .find(directory => fs.existsSync(path.join(directory, 'toolchains/llvm/prebuilt/linux-x86_64/bin/clang++')));
  if (!ndk) throw new Error('Android NDK not found');
  const compiler = path.join(ndk, 'toolchains/llvm/prebuilt/linux-x86_64/bin/clang++');
  const cxxRepository = 'https://android.googlesource.com/platform/external/libcxx';
  const cxxRevision = 'ac104f5121944a74aa012b04a3c3085e5ecc8bbf';
  const cxxHeaders = path.join(project, '.vintf-cxx-source');
  execFileSync('git', ['clone', '--quiet', '--depth', '1', '--branch', 'android-10.0.0_r1', cxxRepository, cxxHeaders], { timeout: 120000 });
  if (execFileSync('git', ['-C', cxxHeaders, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).trim() !== cxxRevision) throw new Error('Android 10 libc++ header revision differs');
  fs.mkdirSync(output, { recursive: true });
  const fixtureRoot = path.join(output, 'fixtures');
  fs.mkdirSync(fixtureRoot);
  const fixtures = [];
  async function fixture(name, text, source, control = null) {
    const root = text.match(/<(manifest|compatibility-matrix)\b[^>]*\btype=["'](device|framework)["']/);
    if (!root) throw new Error(`Fixture has no VINTF root/type: ${source}`);
    fs.writeFileSync(path.join(fixtureRoot, name), text);
    fixtures.push({ name, source, root: root[1], type: root[2], control, aidl: /format=["']aidl["']/.test(text),
      sha256: await fileHash(path.join(fixtureRoot, name)) });
  }
  await fixture('control-hidl.xml', '<manifest version="1.0" type="device"><hal format="hidl"><name>android.hardware.light</name><transport>hwbinder</transport><version>2.0</version><interface><name>ILight</name><instance>default</instance></interface></hal></manifest>', 'synthetic HIDL control', 'accepted');
  await fixture('control-invalid-format.xml', '<manifest version="1.0" type="device"><hal format="invalid"><name>android.hardware.light</name></hal></manifest>', 'synthetic invalid HAL format', 'rejected');
  await fixture('control-malformed.xml', '<manifest version="1.0" type="device"><hal>', 'synthetic malformed XML', 'rejected');
  for (const root of ['manifest', 'compatibility-matrix']) for (const type of ['device', 'framework']) {
    await fixture(`control-empty-${root}-${type}.xml`, `<${root} version="1.0" type="${type}"></${root}>`, 'synthetic duplicate-document control', 'accepted');
  }
  await fixture('probe-aidl-v1.xml', '<manifest version="1.0" type="device"><hal format="aidl"><name>android.hardware.light</name><version>1</version><interface><name>ILights</name><instance>default</instance></interface></hal></manifest>', 'synthetic AIDL format probe; not a vendor declaration change');
  for (const root of ['manifest', 'compatibility-matrix']) {
    await fixture(`probe-meta-v2-${root}.xml`, `<${root} version="2.0" type="device"></${root}>`, 'synthetic metadata version probe; not a vendor declaration change');
  }
  for (const role of ['donor-system', 'donor-vendor', 'base-vendor']) {
    const root = path.join(config, role, 'etc/vintf');
    for (const filename of files(root).filter(item => item.endsWith('.xml'))) {
      await fixture(`${role}-${path.relative(root, filename).replaceAll('/', '__')}`, fs.readFileSync(filename, 'utf8'), path.relative(config, filename));
    }
  }
  if (!fixtures.some(item => item.aidl && item.source.startsWith('base-vendor/'))) throw new Error('Actual vendor AIDL fixtures required');
  const results = [];
  for (const [abi, directory, target, qemu, linker] of [
    ['ELF32-machine40', 'lib', 'armv7a-linux-androideabi29', 'qemu-arm', 'linker'],
    ['ELF64-machine183', 'lib64', 'aarch64-linux-android29', 'qemu-aarch64', 'linker64'],
  ]) {
    const libraries = path.join(vintfRoot, directory);
    const library = path.join(libraries, 'libvintf.so');
    const metadata = parseReadelf(execFileSync('readelf', ['--wide', '--dynamic', '--dyn-syms', library], { encoding: 'utf8' }));
    const api = metadata.exports.filter(name => name.includes('VintfObject18CheckCompatibility') && name.includes('CheckFlags4Type'));
    if (api.length !== 1 || !api[0].includes('St3__1')) throw new Error('Expected Android 10 VINTF static API and platform libc++ ABI absent');
    const executable = path.join(output, `${directory}-vintf-parser`);
    execFileSync(compiler, ['-target', target, '-std=c++17', '-nostdinc++', `-I${path.join(cxxHeaders, 'include')}`, '-nostdlib++', '-unwindlib=none',
      '-fno-exceptions', '-fno-rtti', path.join(project, 'tests/vintf-parser.cpp'), `-L${libraries}`,
      '-Wl,--no-as-needed', '-l:libvintf.so', '-l:libc++.so', '-Wl,--allow-shlib-undefined', '-Wl,-z,now', '-o', executable]);
    const harness = parseReadelf(execFileSync('readelf', ['--wide', '--dyn-syms', executable], { encoding: 'utf8' }));
    if (!harness.imports.includes(api[0])) throw new Error('Harness API does not match original donor export');
    const stockLinker = await executableLinkerCopy(path.join(runtimeRoot, 'donor/bin', linker));
    const observations = [];
    for (const item of fixtures) {
      const run = spawnSync(qemu, ['-E', `LD_LIBRARY_PATH=${libraries}:${path.join(runtimeRoot, 'donor', directory)}`,
        stockLinker, executable, path.join(fixtureRoot, item.name), item.root, item.type],
        { encoding: 'utf8', timeout: 15000, maxBuffer: 256 * 1024 });
      const log = `${run.stdout ?? ''}${run.stderr ?? ''}${run.error ? `\n${run.error.message}` : ''}`;
      const code = Number(log.match(/VINTF_PARSER_RESULT=(-?\d+)/)?.[1] ?? NaN);
      const parsed = code === -17 ? true : code === -22 ? false : null;
      fs.writeFileSync(path.join(output, `${directory}-${item.name}.txt`), log);
      observations.push({ fixture: item.name, aidl: item.aidl, parsed, result: Number.isFinite(code) ? code : null,
        executionPassed: run.status === 0 && parsed !== null, exit: run.status, signal: run.signal });
    }
    results.push({ abi, librarySha256: await fileHash(library), executableSha256: await fileHash(executable), api: api[0], observations });
    fs.unlinkSync(executable);
  }
  const controlsPassed = results.every(result => fixtures.filter(item => item.control).every(item => {
    const observation = result.observations.find(entry => entry.fixture === item.name);
    return observation.executionPassed && observation.parsed === (item.control === 'accepted');
  }));
  const completed = controlsPassed && results.every(item => item.observations.every(entry => entry.executionPassed));
  const report = { schema: 1, source: runtime.source, nativeRun: process.env.NATIVE_RUN_ID, donorDependencies: vintf.files,
    cxxHeaderSource: { repository: cxxRepository, revision: cxxRevision },
    fixtures, results, controlsPassed, completed, parserOnly: true, fullVintfCompatibilityValidated: false,
    frameworkHalTested: false, readyToPackage: false, deviceBootTested: false };
  fs.writeFileSync(path.join(output, 'vintf-parser.json'), JSON.stringify(report, null, 2));
  const summary = '# Original donor VINTF parser execution\n\n' + results.map(item => {
    const aidl = item.observations.filter(entry => entry.aidl && fixtures.find(fixture => fixture.name === entry.fixture).source.startsWith('base-vendor/'));
    return `- ${item.abi}: ${item.observations.length} XML fixtures executed; vendor AIDL accepted ${aidl.filter(entry => entry.parsed === true).length}/${aidl.length}.`;
  }).join('\n') + `\n\nControls passed: ${controlsPassed}. Parser execution completed: ${completed}. Rejection of a fixture is a compatibility finding, not a failed diagnostic. This does not test services or establish full VINTF/boot compatibility.\n`;
  fs.writeFileSync(path.join(output, 'summary.md'), summary);
  console.log(summary);
  if (!completed) process.exitCode = 1;
}

main().catch(error => {
  fs.mkdirSync(output, { recursive: true });
  fs.writeFileSync(path.join(output, 'error.txt'), error.stack ?? error.message);
  console.error(error.stack);
  process.exitCode = 1;
});
