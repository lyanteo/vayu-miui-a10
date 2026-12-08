import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { assertCrossBuildHost, inspectElfIdentity, targets, compileArguments, localeGuard,
  parseDepfile, auditSelectedClosure, manualLinkArguments } from '../scripts/hal-light-adapter-cross-build.mjs';
import { fetchSourceResponse } from '../scripts/hal-light-adapter-runner.mjs';

const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const hash = value => createHash('sha256').update(value).digest('hex');
const read = name => fs.readFileSync(path.join(project, name), 'utf8');
const fixture = name => read(`tests/hal-light-adapter-fixtures/${name}`);

test('the light adapter pins both interface contracts and real generated headers', () => {
  const doc = read('docs/hal-light-adapter.md');
  for (const sha of ['d4ed2f0e14f9e914d0b1275d2e0363192fe30aca9059c84edb5fad15995f9ec4',
    'd9584bfcaedd6e62cf337881748246b23e36cbc2bc3aa84c01b6a1e622061400',
    'a5895a298c15daea6f64080432b903e8274f6935d3afa1816b7f101499ed6e05',
    '83ea88f6dddeffdd6140367c80c57943ef130a32fb052cbf41068d045379d002',
    '6f56a5f5b3755d5d10b8bc359efa5808cc2356d68f71bde5d195dec8c43e5f6e',
    '5bd34a9613e35db86e73d142079906aff73c40d9a18ab787391cda610bc12b95',
    'b70f1835609d5cb145ec63090e8fa14e0eca7d55855451d833cfcca96028c9e7',
    '4a094d2ec930cfc1d8cdabd3fe121136b2f9890518ccde183e48e2e279420518']) assert.ok(doc.includes(sha), `missing source checksum ${sha}`);
  assert.match(read('compat/hal-light-adapter/android.cpp'), /AIBinder_isRemote\(binder\.get\(\)\)/);
  assert.match(read('compat/hal-light-adapter/android.cpp'), /static_assert\(static_cast<int32_t>\(aidl::LightType::MICROPHONE\) == 8\)/);
  assert.match(read('compat/hal-light-adapter/android.cpp'), /EX_UNSUPPORTED_OPERATION/);
  assert.match(read('compat/hal-light-adapter/service.cpp'), /configureRpcThreadpool\(4, true\)/);
  assert.match(read('compat/hal-light-adapter/service.cpp'), /registerAsService\("default"\)/);
  assert.match(read('compat/hal-light-adapter/Android.bp'), /android\.hardware\.light@2\.0/);
  assert.match(read('compat/hal-light-adapter/Android.bp'), /android\.hardware\.light-V1-ndk_platform/);
});

test('the selected stock XMLs document opposite real provider interfaces', () => {
  const vendor = fixture('vayu-lights-aidl.xml');
  // XML files are newline terminated in git; the report excerpts are not.
  const donor = fixture('donor-light-hidl.xml').trimEnd();
  const matrix = fixture('donor-matrix-light-hidl.xml').trimEnd();
  assert.equal(hash(vendor), '570ac710477a2e70c8c983e4eea18ddd398907af0502ac95557f4293e9f85cc9');
  assert.equal(hash(donor), '09ffc1aed7a033c8e56afc3516a10094adb8f248b28bdeb999fdb92d38396520');
  assert.equal(hash(matrix), '0918ffd4f41fb94ce0c58c0e7affb4b027a268d89bf8aa03ec0a7c31a67cbb60');
  assert.match(vendor, /format="aidl"[\s\S]*<fqname>ILights\/default<\/fqname>/);
  assert.match(donor, /format="hidl"[\s\S]*?<name>ILight<\/name>[\s\S]*?<instance>default<\/instance>/);
  assert.match(matrix, /format="hidl" optional="true"[\s\S]*?<name>ILight<\/name>[\s\S]*?<instance>default<\/instance>/);
});

test('the small stock-ELF report pins the real provider and its direct dependency edge', () => {
  const elf = JSON.parse(read('tests/hal-light-adapter-fixtures/vayu-lights-elf.json'));
  assert.equal(elf.reportSha256, '7c21a6180ea4ffcc7d81eca00fcb3990f0b9ec5cb48b80f9e8d40106db32e2f3');
  assert.equal(elf.path, '/vendor/bin/hw/android.hardware.lights-service.qti');
  assert.equal(elf.abi, 'ELF64-machine183');
  assert.deepEqual(elf.needed, ['libbase.so', 'liblog.so', 'libhardware.so', 'libbinder_ndk.so',
    'android.hardware.light-V1-ndk_platform.so', 'libc++.so', 'libc.so', 'libm.so', 'libdl.so']);
  assert.equal(elf.aidlBinding.requiredImport, 'AIBinder_markVintfStability@LIBBINDER_NDK30');
  assert.equal(elf.aidlBinding.dependencyReviewRun, '47858948335');
});

test('host test uses stateful fake contract only and cannot open or register Binder', () => {
  const source = read('tests/hal-light-adapter.cpp');
  assert.match(source, /struct FakeConnector final : Connector/);
  assert.match(source, /struct FakeBackend final : Backend/);
  assert.doesNotMatch(source, /AServiceManager_|open\s*\(|registerAsService|\/dev\/.*binder/);
  assert.match(read('.github/workflows/hal-light-adapter.yml'), /node --test tests\/\*\.test\.mjs/);
  assert.match(read('compat/hal-light-adapter/Android.bp'), /android\.hardware\.light@2\.0/);
  assert.match(read('compat/hal-light-adapter/Android.bp'), /android\.hardware\.light-V1-ndk_platform/);
  assert.match(read('.github/workflows/hal-light-adapter.yml'), /No Binder proxy is opened/);
});

test('the platform cross-build rejects Android and ordinary/self-hosted Linux before any checkout', () => {
  const env = { GITHUB_ACTIONS: 'true', RUNNER_ENVIRONMENT: 'github-hosted',
    GITHUB_REPOSITORY: 'lyanteo/vayu-miui-a10', RUNNER_TEMP: '/runner/temp' };
  assert.doesNotThrow(() => assertCrossBuildHost({ platform: 'linux', env }));
  for (const platform of ['android', 'darwin']) assert.throws(() => assertCrossBuildHost({ platform, env }), /restricted/);
  for (const override of [{ RUNNER_ENVIRONMENT: 'self-hosted' }, { GITHUB_ACTIONS: '' },
    { GITHUB_REPOSITORY: 'another/repository' }, { RUNNER_TEMP: 'relative/temp' }]) {
    assert.throws(() => assertCrossBuildHost({ platform: 'linux', env: { ...env, ...override } }), /restricted/);
  }
});

test('relocatable Android object identity distinguishes class, machine and executable/shared types', () => {
  for (const target of targets) {
    const bytes = Buffer.alloc(64);
    bytes.write('\x7fELF'); bytes[4] = target.class; bytes[5] = 1;
    bytes.writeUInt16LE(1, 16); bytes.writeUInt16LE(target.machine, 18);
    assert.match(inspectElfIdentity(bytes, target, 1), /^ELF(?:32|64)-machine/);
    for (const expected of [2, 3]) assert.throws(() => inspectElfIdentity(bytes, target, expected), /ELF type\/ABI/);
    const other = targets.find(item => item.arch !== target.arch);
    assert.throws(() => inspectElfIdentity(bytes, other, 1), /ELF type\/ABI/);
    bytes[5] = 2;
    assert.throws(() => inspectElfIdentity(bytes, target, 1), /ELF type\/ABI/);
  }
});

test('manual Android compile uses Q headers, VINTF-stable real generated code and platform C++ ABI', () => {
  for (const target of targets) {
    const args = compileArguments(target, ['/pinned/Q/include', '/pinned/vndk/include']);
    assert.equal(args[args.indexOf('-target') + 1], target.target);
    assert.ok(args.includes('-nostdinc++'));
    assert.ok(args.includes('-DBINDER_STABILITY_SUPPORT=1'));
    assert.ok(args.includes('-D__ANDROID_VNDK__=1'));
    assert.ok(args.includes(`-D${localeGuard}=1`));
    assert.ok(!args.some(value => /__ndk1|--unresolved-symbols|--allow-multiple-definition/.test(value)));
  }
});

test('compiler depfiles preserve escaped paths and continuation boundaries for source hashing', () => {
  const text = 'test.o: /source/core.cpp /source/a\\ b.h \\\n /source/another.h /source/a\\ b.h\n';
  assert.deepEqual(parseDepfile(text), ['/source/core.cpp', '/source/a b.h', '/source/another.h']);
  assert.throws(() => parseDepfile('no-target'), /Invalid compiler/);
  assert.throws(() => parseDepfile('test.o: tail\\'), /Truncated/);
});

test('manual link disables implicit SDK libraries and keeps unresolved DSO checks distinct', () => {
  for (const target of targets) {
    const args = manualLinkArguments(target);
    assert.ok(args.includes('-nostdlib'));
    assert.ok(args.includes('-nodefaultlibs'));
    assert.ok(args.includes('-Wl,--no-undefined'));
    assert.ok(args.includes('-Wl,--allow-shlib-undefined'));
    assert.ok(args.includes(`-Wl,--dynamic-linker,/system/bin/${target.linker}`));
    assert.ok(!args.some(argument => /^-l(?:binder|c|m|dl|log|utils|hidl)/.test(argument)));
  }
});

const elf = (path, needed, imports = [], exports = [], abi = 'ELF64-machine183') => ({ path, name: path,
  abi, needed, versionedImports: imports, versionedExports: exports });
test('selected platform closure tracks transitive Binder version gaps and never borrows another ABI', () => {
  const request = { name: 'AIBinder_markVintfStability', version: 'LIBBINDER_NDK30' };
  const root = elf('service', ['light.so'], [request]);
  const light = elf('light.so', ['binder.so']);
  const wrongBinder = elf('binder.so', [], [], [{ ...request, default: true }], 'ELF32-machine40');
  let result = auditSelectedClosure([root], [light, wrongBinder]);
  assert.equal(result.passed, false);
  assert.deepEqual(result.missingDependencies, [{ requester: 'light.so', name: 'binder.so', abi: 'ELF64-machine183' }]);
  assert.equal(result.symbolGaps.length, 1);
  const binder = elf('binder.so', [], [], [{ ...request, default: true }]);
  result = auditSelectedClosure([root], [light, binder]);
  assert.equal(result.passed, true);
  assert.equal(result.namespaceValidated, false);
  assert.equal(result.symbolParser, 2);
  assert.equal(result.libraries.length, 3);
  assert.throws(() => auditSelectedClosure([root], [light, light]), /Ambiguous/);
});

test('rate-limit retries preserve the same immutable URL and bound Retry-After without waiting in tests', async () => {
  const calls = [], waits = [];
  const url = 'https://android.googlesource.com/platform/hardware/interfaces/+/fixed/light/2.0/ILight.hal?format=TEXT';
  const responses = [new Response('', { status: 429, headers: { 'retry-after': '3600' } }),
    new Response('', { status: 503 }), new Response('pinned-text')];
  const response = await fetchSourceResponse(url, { fetcher: async requested => { calls.push(requested); return responses.shift(); },
    wait: async milliseconds => { waits.push(milliseconds); } });
  assert.equal(await response.text(), 'pinned-text');
  assert.deepEqual(calls, [url, url, url]);
  assert.deepEqual(waits, [8000, 2000]);
  let failures = 0;
  await assert.rejects(fetchSourceResponse(url, { fetcher: async () => { ++failures; return new Response('', { status: 429 }); }, wait: async () => {} }), /429/);
  assert.equal(failures, 4);
});
