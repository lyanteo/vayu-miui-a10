// Bind the entire evaluated read-only helper graph BEFORE importing any helper.
// Verifying only a root module does not bind its transitive evaluated imports.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { createHash } from 'node:crypto';
export const helperPin = 'f6714a9820d8e8af94d51a6179b051fc6ee7975c8624bfbc228ce92c62e67883';
export const helperClosurePins = Object.freeze({
  'scripts/hal-light-adapter-cross-build.mjs': helperPin,
  'scripts/native-audit.mjs': '272b7b3499629d84038b00a4a260c47394a9346c78fbd1b5258ad67c8933c550',
  'scripts/prepare-runtime-inputs.mjs': '18813c9c1a4b9bbb7d9265a3e0568b74bf5ac7df8c9e5b2aa354393f6a612097',
  'scripts/prepare-vintf-inputs.mjs': '7808d6125265aee47a7afbd20493e8e2847dc12f0fc42f9a5c9950b9400c4b8d',
  'scripts/cache.mjs': 'cc36148f9826bfa07b8074831902810d04e3a467169149258e2306250acf00b9',
  'scripts/stream-ota.mjs': 'aef2e654f6847b0b54a4bf36a60e2e47942f8fd25b0d5169067c5f9421de124d',
});
const helperProject = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
export function verifyHelperImportClosure({ root = helperProject, filesystem = fs } = {}) {
  const records = [], edges = [];
  for (const [member, expected] of Object.entries(helperClosurePins)) {
    const filename = path.join(root, member);
    if (!filesystem.lstatSync(filename).isFile() || filesystem.realpathSync(filename) !== filename)
      throw new Error(`Reviewed helper is not an ordinary canonical source file: ${member}`);
    const descriptor = filesystem.openSync(filename, filesystem.constants.O_RDONLY | filesystem.constants.O_NOFOLLOW);
    let bytes;
    try {
      const before = filesystem.fstatSync(descriptor, { bigint: true });
      if (!before.isFile() || before.nlink !== 1n || before.size > 1024n * 1024n) throw new Error(`Unsafe reviewed helper input: ${member}`);
      bytes = filesystem.readFileSync(descriptor);
      const after = filesystem.lstatSync(filename, { bigint: true });
      if (!after.isFile() || [before.dev, before.ino, before.mode, before.size, before.ctimeNs, before.mtimeNs].map(String).join(':')
          !== [after.dev, after.ino, after.mode, after.size, after.ctimeNs, after.mtimeNs].map(String).join(':'))
        throw new Error(`Reviewed helper changed while hashing: ${member}`);
    } finally { filesystem.closeSync(descriptor); }
    const actual = createHash('sha256').update(bytes).digest('hex');
    if (actual !== expected) throw new Error(`Reviewed helper import closure SHA-256 differs before evaluation: ${member}`);
    const text = bytes.toString('utf8');
    if (/\bimport\s*\(|\brequire\s*\(/.test(text)) throw new Error(`Unexpected dynamic helper import: ${member}`);
    const imports = [...text.matchAll(/^(?:import|export)\b[^;]*?\bfrom\s*['"]([^'"]+)['"]\s*;/gm),
      ...text.matchAll(/^import\s*['"]([^'"]+)['"]\s*;/gm)].map(match => match[1]);
    for (const dependency of imports) {
      if (dependency.startsWith('node:')) continue;
      if (!dependency.startsWith('./')) throw new Error(`Unreviewed nonlocal helper import: ${member}`);
      const target = path.posix.normalize(path.posix.join(path.posix.dirname(member), dependency));
      if (!Object.hasOwn(helperClosurePins, target)) throw new Error(`Unbound transitive evaluated helper: ${member} -> ${target}`);
      edges.push({ requester: member, dependency: target });
    }
    records.push({ member, bytes: bytes.length, sha256: actual });
  }
  return { verifiedBeforeEvaluation: true, files: records, edges };
}
export const helperImportClosureEvidence = verifyHelperImportClosure();
// Small source/configuration inputs used by this diagnostic and its reused
// Lights prerequisite. Keep their final hashes beside the runtime-cache ledger.
export const projectIntegrityInputs = Object.freeze([
  'roms.json', '.github/workflows/hal-vibrator-adapter.yml',
  'scripts/hal-vibrator-adapter-pins.mjs', 'scripts/hal-vibrator-adapter-cross-build.mjs', 'scripts/hal-vibrator-adapter-runner.mjs',
  // cache.extractorKey() reads audit.mjs directly; cache.mjs is bound above as
  // an evaluated helper, but this non-imported producer input needs its own row.
  'scripts/audit.mjs',
  ...['Android.bp', 'android.cpp', 'android.h', 'core.cpp', 'core.h', 'service.cpp',
    'vayu_vibrator_hidl_to_aidl_bridge.rc', 'vayu_vibrator_hidl_to_aidl_bridge.xml'].map(member => `compat/hal-vibrator-adapter/${member}`),
  'tests/hal-vibrator-adapter.cpp', 'tests/hal-vibrator-adapter-contract.test.mjs', 'docs/hal-vibrator-adapter.md',
  ...['core.cpp', 'core.h', 'android.cpp', 'android.h', 'service.cpp'].map(member => `compat/hal-light-adapter/${member}`),
]);
export function snapshotProjectIntegrity({ root = helperProject, filesystem = fs } = {}) {
  const fs = filesystem;
  if (!path.isAbsolute(root) || !fs.lstatSync(root).isDirectory() || fs.realpathSync(root) !== root)
    throw new Error('Canonical project input root required');
  const closure = verifyHelperImportClosure({ root, filesystem });
  const files = [...new Set([...projectIntegrityInputs, ...Object.keys(helperClosurePins)])].map(member => {
    const filename = path.join(root, member);
    if (!fs.lstatSync(filename).isFile() || fs.realpathSync(filename) !== filename)
      throw new Error(`Project input must be ordinary and canonical: ${member}`);
    const descriptor = fs.openSync(filename, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
    try {
      const before = fs.fstatSync(descriptor, { bigint: true });
      const identity = item => [item.dev, item.ino, item.mode, item.uid, item.nlink, item.size, item.ctimeNs, item.mtimeNs].map(String).join(':');
      if (!before.isFile() || before.nlink !== 1n || before.size > 1024n * 1024n) throw new Error(`Unsafe bounded project input: ${member}`);
      const bytes = fs.readFileSync(descriptor), after = fs.lstatSync(filename, { bigint: true });
      if (!after.isFile() || identity(before) !== identity(after) || identity(before) !== identity(fs.fstatSync(descriptor, { bigint: true }))
          || fs.realpathSync(filename) !== filename || BigInt(bytes.length) !== before.size)
        throw new Error(`Project input changed while hashing: ${member}`);
      return { member, bytes: bytes.length, sha256: createHash('sha256').update(bytes).digest('hex'), identity: identity(before) };
    } finally { fs.closeSync(descriptor); }
  });
  return { role: 'evaluated-helpers-and-project-inputs', evaluatedHelperImportClosure: closure, files };
}
const modules = await Promise.all(['hal-light-adapter-cross-build.mjs', 'prepare-runtime-inputs.mjs', 'prepare-vintf-inputs.mjs', 'cache.mjs']
  .map(member => import(pathToFileURL(path.join(helperProject, 'scripts', member)).href)));
export const reviewedHelpers = Object.freeze(Object.assign({}, ...modules));
const { qCxx, compilerRt, privateLoaderSource, qBuild, qCompiler, qLlvm, snapshotPin, snapshotHeaderAnchors } = reviewedHelpers;
export const pins = Object.freeze({
  q: { repository: 'platform/hardware/interfaces', revision: '4dd458dab6c7a29fc5394fd20b1e7931a3caabec', tree: '133ca50d3bd7365d3f7d5ce77dd08410dc2cc140' },
  r: { repository: 'platform/hardware/interfaces', revision: '3fe3ba022e4da87110ca194b3ce6ad03f3c86e23', tree: '9c23ff5b6a7e2dc1b0ca87cd21b8712cf03e9b8c' },
  fq: { repository: 'platform/frameworks/base', revision: '57bb140be9e48cf08acba131f7463e461777bb8e', tree: 'b2be6e47b87e029355de4de713685713fb39a34e' },
  fr: { repository: 'platform/frameworks/base', revision: '34a1b9c951c38537ab96b69bc308f6e0884823f5', tree: '2b7738b532ff78a379dee164cccaf9d514953234' },
  nr: { repository: 'platform/frameworks/native', revision: 'b8293fd0e0fdf278b0adc7315bf04fafd48b9ca7', tree: '5bc4942b01f746a803ffe4019217cf97275caa3a' },
  hq: { repository: 'platform/system/libhidl', revision: '0a5a8e42404174e8e183957c4a51c4e611ad851d', tree: '3cdc09f9859f0f721e9fb431d45cfb13c8fc9bad' },
  qLinker: { repository: 'platform/bionic', revision: '290c0cb5044b643e5d6cbcb1a5b275541ca3a89e', tree: 'e060019567adf0d4f64d6e60fbe6f82a5b715af4' },
  v: snapshotPin, qCxx, compilerRt, privateLoaderSource, qBuild, qCompiler, qLlvm,
});
export const aidlRoot = 'include/generated-headers/hardware/interfaces/vibrator/aidl/android.hardware.vibrator-ndk_platform-source/gen';
export const generatedSources = Object.freeze({
  'IVibrator.cpp': 'd0f1c7d1785ba8d04ee6020e21e7d2e83166ead748752855707dbcb207c0b420',
  'IVibratorCallback.cpp': '7cb1545aac5e570a83e7c7ac21899f6f3af3cbf24e165e4659107cc6dd3dc1ef',
  'CompositeEffect.cpp': '5824b016ed653098315204ca2dcc6bf3a80be2de1ef0dca7266ba1f96263e8e6',
});
export const generatedHeaders = Object.freeze({
  'IVibrator.h': '46ab9617e6ba014d8d3277985d61268f9e5ba8baecc157995ff0734ab1941422',
  'IVibratorCallback.h': '1aa3b95a46ee04de7cfba2c55432f0bc5c276ac3cb9596896c6642aff957b386',
  'BnVibrator.h': '96f14b141eb2b5f3b0c17da02cd99176882fb984ac9b5c756a1ab52d225781cc',
  'BpVibrator.h': 'e9f21441744179ee0aafe50f2dd8a2835ad62174031eab3e80a13f611b1ba3af',
  'BnVibratorCallback.h': 'b54541e0e568362b5030193b204ec57d02892509ff3a72db9d2327dabeefd595',
  'BpVibratorCallback.h': 'd7afbb7e32213c8f73bbc7196d131cfb4d5253e18200694b39bcae5681b0285e',
  'Effect.h': '68fdf365f22ad9a5cf3cf753d77bb1c4b165a256d35362113b55b81125813c7a',
  'EffectStrength.h': 'b5aec9c72596fc5446dc90de077f80ab4512edca2b7048c8a287f987c8616ec4',
  'CompositeEffect.h': 'e8fd335ab69d7770eec859f598e61b97551be5251372fe18f1602a6aaf537c3f',
  'CompositePrimitive.h': 'c629ed205d4523b32bc30483b7221ab77c77722fc70f0668bc9cc8301c97d9ca',
});
const hidlHashes = [
  ['1.0', 'e78af58557b39b5fd1e683f47409a331dfa40614148b2fc202077fd1e47f179d', '5fc39ff6169ef18e98d40e718958ed6567bf9e55090e3832e7a8562b2182fa98'],
  ['1.1', '3cc0f7a5e4d5aac3094343a3ec9556db0cd92cffe28a1d7f0c0cb1b942c8a24f', '44bf18f287e4fa059b8262fe8e305b84d7b43f363c2c21f287dca50a74415d06'],
  ['1.2', 'fe7e9305ed04e5c254e39e55c74aa37ef0429908c0c4ec65a8386fb9bddb263d', '0c4e8ae8058130116455b2cbb2fa35cf63bd508a263bfd1280154f5e87d0b8e6'],
  ['1.3', '8bc970ce43fb17e07077413855e4bbfeaa72fa8419daba8a7765f3ed539662b9', 'd613dd331067a242ef390251ed05f7578453f9989e9949bc0c9bac2cb2db3d2a'],
];
export const snapshotAnchors = Object.freeze({
  ...snapshotHeaderAnchors,
  'frameworks/native/libs/binder/include/binder/ProcessState.h': '1bb2dc7e86991135bf347d6247b35dd49490962b5569765f3407a92c5de21222',
  ...Object.fromEntries(hidlHashes.flatMap(([v, header, types]) => ['IVibrator.h', 'types.h'].map((name, index) =>
    [`generated-headers/hardware/interfaces/vibrator/${v}/android.hardware.vibrator@${v}_genc++_headers/gen/android/hardware/vibrator/${v}/${name}`, index === 0 ? header : types]))),
  ...Object.fromEntries(Object.entries(generatedHeaders).map(([name, hash]) => [`${aidlRoot.slice(8)}/include/aidl/android/hardware/vibrator/${name}`, hash])),
  ...Object.fromEntries(Object.entries(generatedSources).map(([name, hash]) => [`${aidlRoot.slice(8)}/android/hardware/vibrator/${name}`, hash])),
});
export const sourceFiles = Object.freeze([
  ...[
    ['1.0', '06ea64cc3565777f3b259e400ffa7100d07f3827ad9357b0c5d3c651384e5553', '0fecd34ae64f32eff6aa615fd662349242c0b8b6e303ef05a7cb5776c732f413'],
    ['1.1', 'f95a1e85612f2d0d616eacd2eb63c52d10dfa889f165df57697c30e1f47b4785', '29c8da7a13c40d488f569c812441d5754ee45bdcdb8ce6564f524b708d10a057'],
    ['1.2', '1bfc9fd9536ed09f04bcaf222a332bc919f1565d4d08bddccdebe1bfca8f01b5', 'a0aefa29881235c21e4761d15c55edc35ef85c2e0d9e01d0966176d1dbf5f811'],
    ['1.3', '0f7ff73793548d5154014059b7e0fe9ef6355d32218ace157954d02055f5248b', '2e313dc27a1327a29862ab3e085917f75c9e996f7c8df5a0ce37b9a0ed076b80'],
  ].flatMap(([v, header, types]) => [['q', `vibrator/${v}/IVibrator.hal`, header], ['q', `vibrator/${v}/types.hal`, types]]),
  ['r', 'vibrator/aidl/android/hardware/vibrator/IVibrator.aidl', 'ed2c6424dc672fdccf73cb95cdc454ac19fd95fe894cb1c4263b4a89bce57363'],
  ...Object.entries({
    'IVibrator.aidl': '32e80eda5d811af4b3703d200ceb9d0af92f277e0efe68f0356d4d12b8a827fb',
    'IVibratorCallback.aidl': '30bc7eabdfc95e4205c0c9af7423c349b2620dd49a91281630db5db17eef4256',
    'Effect.aidl': 'b94e4fb0a996b6599a7bf37e94afa3955a46e73c855ab9e846188dbafee3a288',
    'EffectStrength.aidl': 'f9b72b6ceac2640bf015c742c88f503bf88cfdedc0c28d3e969f8eae053c089e',
    'CompositeEffect.aidl': 'deb79d453cb7fb81af87fc346ea4c21cb7a3bc17fcee16e286ad702508821f0c',
    'CompositePrimitive.aidl': 'c24585673c83de6ef16a5babc341cec1fe8894350551c3c9972db07d140c2485',
  }).map(([name, hash]) => ['r', `vibrator/aidl/aidl_api/android.hardware.vibrator/1/android/hardware/vibrator/${name}`, hash]),
  ['r', 'vibrator/aidl/aidl_api/android.hardware.vibrator/1/.hash', 'e74579eff2fd10bd6c4e2d441f65b5d8cf3494c6e4ce9a4a1da8a2b7243dff3c'],
  ['fq', 'services/core/jni/com_android_server_VibratorService.cpp', 'b4b738b0c3ade2d885f4d7fac394fbbd9073d372109da737daba3247c3a5d0a1'],
  ['fr', 'services/core/jni/com_android_server_VibratorService.cpp', '935b76d4f2dae10f0f3b33659d61b4f0905a74110b07415737a53690e134ae42'],
  ['hq', 'transport/base/1.0/IBase.hal', 'ec7fd79ed02dfa85bc499426adae3ebe23ef0524f3cd6957139324b83b18ca4c'],
  // lookup_version_info explicitly maps raw request indices 0 and 1 to no version
  // in both Q and the exact R bionic revision already used by the loader profile.
  ['qLinker', 'linker/linker.cpp', 'd08cf923e13a0937d6218c1ba52287d9989df083401f9ba938ee87203d1fbcc5'],
  ['privateLoaderSource', 'linker/linker.cpp', 'df9bbe818852308ffc941436023dd82a859d4d27424db8d6d543eaebb489b899'],
  ['nr', 'libs/binder/ProcessState.cpp', '32ab9883b81d55a899260f0acb922d2fc76cffd14870bfdb25ed3743384ae01d'],
  ['nr', 'libs/binder/ndk/service_manager.cpp', '1017af47620b03db27d30b601a59689de0bb0067cbbedf9c62c8c3657285d183'],
  ['nr', 'libs/binder/ndk/include_ndk/android/binder_ibinder.h', 'd42c9c0295d47a95d51b4e2b3ca34d06f21a58d3ec0fef1a71593580841f1b2f'],
  ['nr', 'libs/binder/ndk/include_ndk/android/binder_status.h', '6f56a5f5b3755d5d10b8bc359efa5808cc2356d68f71bde5d195dec8c43e5f6e'],
  ['nr', 'libs/binder/ndk/include_platform/android/binder_manager.h', '210d1818d23316c4019dbbd23276659ce7964e19c5a590fee807f91f91f31698'],
  ['nr', 'libs/binder/ndk/libbinder_ndk.map.txt', '17bdc77826ce2fa21732a72130c3b6ccb962521b63f8f11ba20dfbac9d6b3f3c'],
  ...Object.entries(snapshotAnchors).map(([member, hash]) => ['v', `arm64/include/${member}`, hash]),
  ...['qCxx', 'compilerRt', 'privateLoaderSource', 'qBuild', 'qCompiler', 'qLlvm'].flatMap(name =>
    Object.entries(pins[name].anchors).map(([member, hash]) => [name, member, hash])),
]);
