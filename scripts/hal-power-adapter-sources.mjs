import { qCxx, snapshotPin, snapshotHeaderAnchors, compilerRt, qBuild, qCompiler,
  qLlvm, privateLoaderSource, fetchSourceResponse } from './hal-power-adapter-reviewed-helpers.mjs';
import { createHash } from 'node:crypto';

export const pins = Object.freeze({
  hidlQ: { repository: 'platform/hardware/interfaces', revision: '4dd458dab6c7a29fc5394fd20b1e7931a3caabec', tree: '133ca50d3bd7365d3f7d5ce77dd08410dc2cc140' },
  aidlR: { repository: 'platform/hardware/interfaces', revision: '3fe3ba022e4da87110ca194b3ce6ad03f3c86e23', tree: '9c23ff5b6a7e2dc1b0ca87cd21b8712cf03e9b8c' },
  frameworkQ: { repository: 'platform/frameworks/base', revision: '57bb140be9e48cf08acba131f7463e461777bb8e', tree: 'b2be6e47b87e029355de4de713685713fb39a34e' },
  binderR: { repository: 'platform/frameworks/native', revision: 'b8293fd0e0fdf278b0adc7315bf04fafd48b9ca7', tree: '5bc4942b01f746a803ffe4019217cf97275caa3a' },
  libhidlQ: { repository: 'platform/system/libhidl', revision: '0a5a8e42404174e8e183957c4a51c4e611ad851d', tree: '3cdc09f9859f0f721e9fb431d45cfb13c8fc9bad' },
  snapshot: snapshotPin, libcxxQ: qCxx, compilerRt, qBuild, qCompiler, qLlvm, privateLoaderR: privateLoaderSource,
});
export const aidlGeneratedRoot = 'include/generated-headers/hardware/interfaces/power/aidl/android.hardware.power-ndk_platform-source/gen';
export const generatedFiles = Object.freeze({
  [`${aidlGeneratedRoot}/include/aidl/android/hardware/power/IPower.h`]: '267eccf403bc3c63573a4c3be879723225bba13dee2e6bf77792fd9a0ff1ca71',
  [`${aidlGeneratedRoot}/include/aidl/android/hardware/power/BnPower.h`]: '43da1dca74db12fa61a84bcd6945763adb144d80fb8d6b2ae6bdda5fa2a192a7',
  [`${aidlGeneratedRoot}/include/aidl/android/hardware/power/BpPower.h`]: 'b4727b5cfe605d23ec7fac89135a22225276ae89140f9b3787b56d94744a80e7',
  [`${aidlGeneratedRoot}/include/aidl/android/hardware/power/Mode.h`]: '8075245e6934c043c4eb7be0e3e9810e47161c1a77210e70d782b7cf07e084a0',
  [`${aidlGeneratedRoot}/include/aidl/android/hardware/power/Boost.h`]: 'ef4eda36cc01a2ff54de9f17c779e563453c3d9915a078efa98d726a11ab68a8',
  [`${aidlGeneratedRoot}/android/hardware/power/IPower.cpp`]: '61a91d4cd46e29bece1f7f679d76f8d8f1b572242745d19a9349a9a912c05f3a',
  ...Object.fromEntries([
    ['1.0', 'IPower.h', 'fbc59ee8bd46c87504231aa6e92fd775d026a784fff337c57478bfc33e3f8a5d'],
    ['1.0', 'types.h', '686569b51fe7489dca764566eeebacc3b5fb23aa508d897d60ec4718c26bb8a1'],
    ['1.1', 'IPower.h', 'cfa15c13ec9ebd874aebd7a832c38e26294323e1a4d1db60007fa0218c67dcc1'],
    ['1.1', 'types.h', 'e59cb798ca3197f17b3658c134f8393fa1524c7d525d418f5ecd5a6e8099c227'],
    ['1.2', 'IPower.h', '886c3079c1e3612a76c68471348347b760864cd3f6d86c70348117fb9962469a'],
    ['1.2', 'types.h', '590afb422d27d0d7d3d5d1eba71f57f35b49130c9d5a233af911b259dcc6b7f1'],
    ['1.3', 'IPower.h', 'd70a1b721e00d35438e47c9a06c6f230466c8d4aad1386183dfa88d9b4966b25'],
    ['1.3', 'types.h', '3213ffb6874c96df91430d83a4eb8494f81cfac580160656d16e01e7eda4b217'],
  ].map(([version, file, sha]) => [`include/generated-headers/hardware/interfaces/power/${version}/android.hardware.power@${version}_genc++_headers/gen/android/hardware/power/${version}/${file}`, sha])),
});
export const sourceFiles = Object.freeze([
  ['hidlQ', 'power/1.0/IPower.hal', 'deee1dc4948f33af207e1008aba0f6cc07afb7900eab53f33192c8cac137eefc'],
  ['hidlQ', 'power/1.0/types.hal', 'efc83df3f962b93c7c0290d691d7d300dabe12683e2cde3591fb3c0beedce20f'],
  ['hidlQ', 'power/1.1/IPower.hal', '224f9d22a367a0016f09b6dc676f53f1446697d9dc747163032329e5da552de5'],
  ['hidlQ', 'power/1.1/types.hal', '574fd9758b7cab4922c72cc5a9f36d1cd48ffd3425fdd776426653280d3d4138'],
  ['hidlQ', 'power/1.2/IPower.hal', '163e115e833fc1d77cdd4a8cf0c833bb8b8d74fe35c880fe693101d17774926f'],
  ['hidlQ', 'power/1.2/types.hal', '7899b9305587b2d5cd74a3cc87e9090f58bf4ae74256ce3ee36e7ec011822840'],
  ['hidlQ', 'power/1.3/IPower.hal', '5a464e6db53fad223986d655028a18185b73db8e2bfa9663f9042c9623eb0aa0'],
  ['hidlQ', 'power/1.3/types.hal', 'a54a28d39b892d27a3cb06829181c038edcdd9e8eef359543b01e4313ae59aa0'],
  ['aidlR', 'power/aidl/android/hardware/power/IPower.aidl', '493d7ddc523084bb0f4aecb561c20d563cde0c6b8d6345425f873e4af2e2e3cc'],
  ['aidlR', 'power/aidl/android/hardware/power/Mode.aidl', 'b49b5280115c1a2b67faa9e7b1ae8f45eb92755e8ea5b905d401a15cbf73b899'],
  ['aidlR', 'power/aidl/android/hardware/power/Boost.aidl', '27968c4e9674730cc208134cd3341c4c83df335a6bc669b24fa1027d75623587'],
  ['aidlR', 'power/aidl/aidl_api/android.hardware.power/1/android/hardware/power/IPower.aidl', '1f965541e488b3036693793ef1fa29a061da9065d866ced69d5c02abb7e3976a'],
  ['aidlR', 'power/aidl/aidl_api/android.hardware.power/1/android/hardware/power/Mode.aidl', '6ca565d5fcab9458ef43eee91f9a96d6b9b12ae087358e6217b25ac4ed303823'],
  ['aidlR', 'power/aidl/aidl_api/android.hardware.power/1/android/hardware/power/Boost.aidl', '6d06f49b4d62479dd72ff013a32f01ac8cffaea5fe0788ddc756fa316b90ab20'],
  ['aidlR', 'power/aidl/aidl_api/android.hardware.power/1/.hash', '8cc773671b10cd7806141d2b0e15c39b42b39df92b6f9557669bb6891a656654'],
  ['frameworkQ', 'services/core/jni/com_android_server_power_PowerManagerService.cpp', 'c502946c0b1f74514d4641397f923a73b4fd175175f23aa10a3135cc32b3be57'],
  ['frameworkQ', 'services/core/jni/com_android_server_am_BatteryStatsService.cpp', 'e1666d908be36f0d1c05aceb96d62857c64c3217302d420053e3970fc46ade79'],
  ['libhidlQ', 'transport/base/1.0/IBase.hal', 'ec7fd79ed02dfa85bc499426adae3ebe23ef0524f3cd6957139324b83b18ca4c'],
  ['binderR', 'libs/binder/ProcessState.cpp', '32ab9883b81d55a899260f0acb922d2fc76cffd14870bfdb25ed3743384ae01d'],
  ['binderR', 'libs/binder/ndk/service_manager.cpp', '1017af47620b03db27d30b601a59689de0bb0067cbbedf9c62c8c3657285d183'],
  ['binderR', 'libs/binder/ndk/include_ndk/android/binder_status.h', '6f56a5f5b3755d5d10b8bc359efa5808cc2356d68f71bde5d195dec8c43e5f6e'],
  ['binderR', 'libs/binder/ndk/include_ndk/android/binder_ibinder.h', 'd42c9c0295d47a95d51b4e2b3ca34d06f21a58d3ec0fef1a71593580841f1b2f'],
  ['binderR', 'libs/binder/ndk/libbinder_ndk.map.txt', '17bdc77826ce2fa21732a72130c3b6ccb962521b63f8f11ba20dfbac9d6b3f3c'],
  ...['arm', 'arm64'].flatMap(arch => Object.entries({ ...generatedFiles,
    ...Object.fromEntries(Object.entries(snapshotHeaderAnchors).map(([member, sha]) => [`include/${member}`, sha])),
  }).map(([member, sha]) => ['snapshot', `${arch}/${member}`, sha])),
  ...['libcxxQ', 'compilerRt', 'qBuild', 'qCompiler', 'qLlvm', 'privateLoaderR']
    .flatMap(role => Object.entries(pins[role].anchors).map(([member, sha]) => [role, member, sha])),
]);

// Called by the hosted runner only after the stricter repository/workspace guard.
export async function verifySourcePins({ fetcher = fetch, guard } = {}) {
  if (typeof guard !== 'function') throw new Error('Hosted source verification requires an operational guard');
  guard();
  const revisions = await Promise.allSettled(Object.entries(pins).map(async ([name, pin]) => {
    const response = await fetchSourceResponse(`https://android.googlesource.com/${pin.repository}/+/${pin.revision}?format=JSON`, { fetcher });
    if (!response.ok) throw new Error(`Source revision HTTP ${response.status}: ${name}`);
    const metadata = JSON.parse((await response.text()).replace(/^\)\]\}'\s*/, ''));
    if (metadata.commit !== pin.revision || metadata.tree !== pin.tree) throw new Error(`Source tree mismatch: ${name}`);
    return { name, repository: pin.repository, revision: metadata.commit, tree: metadata.tree };
  }));
  const result = { revisions: [], files: [] };
  for (const revision of revisions) { if (revision.status === 'rejected') throw revision.reason; result.revisions.push(revision.value); }
  for (let offset = 0; offset < sourceFiles.length; offset += 3) {
    const chunk = await Promise.allSettled(sourceFiles.slice(offset, offset + 3).map(async ([role, member, expected]) => {
      const pin = pins[role];
      const response = await fetchSourceResponse(`https://android.googlesource.com/${pin.repository}/+/${pin.revision}/${member}?format=TEXT`, { fetcher });
      if (!response.ok) throw new Error(`Source file HTTP ${response.status}: ${member}`);
      const encoded = await response.text();
      if (encoded.length > 2 * 1024 * 1024 || !/^[A-Za-z0-9+/=\r\n]+$/.test(encoded)) throw new Error(`Unbounded/invalid source response: ${member}`);
      const bytes = Buffer.from(encoded, 'base64');
      const sha256 = createHash('sha256').update(bytes).digest('hex');
      if (sha256 !== expected) throw new Error(`Source checksum mismatch: ${member}`);
      return { role, repository: pin.repository, revision: pin.revision, member, bytes: bytes.length, sha256 };
    }));
    let failure;
    for (const entry of chunk) { if (entry.status === 'rejected') failure ??= entry.reason; else result.files.push(entry.value); }
    if (failure) { failure.partialSourceVerification = result; throw failure; }
  }
  return result;
}
