import * as fs from 'node:fs';
import * as path from 'node:path';
import { createHash } from 'node:crypto';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { assertCrossBuildHost, crossBuild, qCxx, snapshotHeaderAnchors, historicalApi29, historicalApi30,
  compilerRt, privateLoaderSource, qBuild, qCompiler, qLlvm } from './hal-light-adapter-cross-build.mjs';

const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const output = process.env.HAL_LIGHT_REPORT_DIR ?? path.join(process.env.RUNNER_TEMP ?? project, 'hal-light-adapter-reports');
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');

export const pins = Object.freeze({
  hidlQ: { repository: 'platform/hardware/interfaces', revision: '4dd458dab6c7a29fc5394fd20b1e7931a3caabec', tree: '133ca50d3bd7365d3f7d5ce77dd08410dc2cc140' },
  aidlR: { repository: 'platform/hardware/interfaces', revision: '3fe3ba022e4da87110ca194b3ce6ad03f3c86e23', tree: '9c23ff5b6a7e2dc1b0ca87cd21b8712cf03e9b8c' },
  frameworkR: { repository: 'platform/frameworks/base', revision: '34a1b9c951c38537ab96b69bc308f6e0884823f5', tree: '2b7738b532ff78a379dee164cccaf9d514953234' },
  binderR: { repository: 'platform/frameworks/native', revision: 'b8293fd0e0fdf278b0adc7315bf04fafd48b9ca7', tree: '5bc4942b01f746a803ffe4019217cf97275caa3a' },
  vndk30Headers: { repository: 'platform/prebuilts/vndk/v30', revision: '5f9884aa352825291757dfd6694b874ad8c1805e', tree: 'b4003df94aa31ffc53655ff075857b3486b9ff3d' },
  libcxxQ: qCxx,
  compilerRt,
  privateLoaderR: privateLoaderSource,
  qBuild,
  qCompiler,
  qLlvm,
});

const sourceFiles = [
  ['hidlQ', 'light/2.0/ILight.hal', 'd4ed2f0e14f9e914d0b1275d2e0363192fe30aca9059c84edb5fad15995f9ec4'],
  ['hidlQ', 'light/2.0/types.hal', 'd9584bfcaedd6e62cf337881748246b23e36cbc2bc3aa84c01b6a1e622061400'],
  ['hidlQ', 'light/2.0/default/Light.cpp', '5af45ffbc9d89edf92a2bdbe8c7600772d7cbe928f70596736d75c4ffb882119'],
  ['aidlR', 'light/aidl/aidl_api/android.hardware.light/1/android/hardware/light/ILights.aidl', '83ea88f6dddeffdd6140367c80c57943ef130a32fb052cbf41068d045379d002'],
  ['aidlR', 'light/aidl/android/hardware/light/ILights.aidl', 'a5895a298c15daea6f64080432b903e8274f6935d3afa1816b7f101499ed6e05'],
  ['aidlR', 'light/aidl/aidl_api/android.hardware.light/1/android/hardware/light/HwLight.aidl', '6511bc4f362a9b08f8bd073e749add2877834364307618bf3beca1cfda9ff9c8'],
  ['aidlR', 'light/aidl/aidl_api/android.hardware.light/1/android/hardware/light/HwLightState.aidl', '5778f896153b02d82b2e8a149e276491eac66ed164dcf95151bf56305d021830'],
  ['aidlR', 'light/aidl/aidl_api/android.hardware.light/1/android/hardware/light/LightType.aidl', '04ef97ab4e24b39bee477d23e3c8dd0f5d8e7fa7849ae13160e1401d13ca2292'],
  ['aidlR', 'light/aidl/aidl_api/android.hardware.light/1/android/hardware/light/FlashMode.aidl', '22b1abe5af27b2d5180cb297467fb2e22a7cce33e581c90b8596d84a7a776cc2'],
  ['aidlR', 'light/aidl/aidl_api/android.hardware.light/1/android/hardware/light/BrightnessMode.aidl', 'c850ac464bc3258d9d5049eff0a9d018c4146d5c64007635f9ba1ac69bf925ec'],
  ['aidlR', 'light/aidl/default/Lights.cpp', '10093af7061bab352f07271a5e51aac7a02eadf0b6a88cc357f208613466888e'],
  ['frameworkR', 'services/core/java/com/android/server/lights/LightsService.java', 'ea3bc9ac3402908ca1f2fc437ab5d23c8f3fc0434924f187eb51fe31f49480b1'],
  ['binderR', 'libs/binder/ndk/include_ndk/android/binder_ibinder.h', 'd42c9c0295d47a95d51b4e2b3ca34d06f21a58d3ec0fef1a71593580841f1b2f'],
  ['binderR', 'libs/binder/ndk/include_ndk/android/binder_status.h', '6f56a5f5b3755d5d10b8bc359efa5808cc2356d68f71bde5d195dec8c43e5f6e'],
  ['binderR', 'libs/binder/ndk/include_platform/android/binder_manager.h', '210d1818d23316c4019dbbd23276659ce7964e19c5a590fee807f91f91f31698'],
  ['binderR', 'libs/binder/ndk/Android.bp', '5bd34a9613e35db86e73d142079906aff73c40d9a18ab787391cda610bc12b95'],
  ['binderR', 'libs/binder/ndk/libbinder_ndk.map.txt', '17bdc77826ce2fa21732a72130c3b6ccb962521b63f8f11ba20dfbac9d6b3f3c'],
  ['vndk30Headers', 'arm64/include/generated-headers/hardware/interfaces/light/2.0/android.hardware.light@2.0_genc++_headers/gen/android/hardware/light/2.0/ILight.h', 'b70f1835609d5cb145ec63090e8fa14e0eca7d55855451d833cfcca96028c9e7'],
  ['vndk30Headers', 'arm64/include/generated-headers/hardware/interfaces/light/2.0/android.hardware.light@2.0_genc++_headers/gen/android/hardware/light/2.0/types.h', 'd2f9726c781c0f8873947c306588d4f33cb929004ec7bb06366a4586210bae53'],
  ['vndk30Headers', 'arm64/include/generated-headers/hardware/interfaces/light/aidl/android.hardware.light-ndk_platform-source/gen/include/aidl/android/hardware/light/ILights.h', '4a094d2ec930cfc1d8cdabd3fe121136b2f9890518ccde183e48e2e279420518'],
  ['vndk30Headers', 'arm64/include/generated-headers/hardware/interfaces/light/aidl/android.hardware.light-ndk_platform-source/gen/include/aidl/android/hardware/light/HwLight.h', 'd65e5aed61d3baaeb9d3b7266211c52ad3cf96e7cdc47492e60af14618a8fb49'],
  ['vndk30Headers', 'arm64/include/generated-headers/hardware/interfaces/light/aidl/android.hardware.light-ndk_platform-source/gen/include/aidl/android/hardware/light/HwLightState.h', '07b57fcd81f099b91713238fbb026b8653cb9de582f68e52ec26b41cea51b545'],
  ['vndk30Headers', 'arm64/include/generated-headers/hardware/interfaces/light/aidl/android.hardware.light-ndk_platform-source/gen/include/aidl/android/hardware/light/LightType.h', '4885968007acc8d49d7c2bdccec5fd88435ebe268be29cdbf1d3697ae95ed537'],
  ['vndk30Headers', 'arm64/include/generated-headers/hardware/interfaces/light/aidl/android.hardware.light-ndk_platform-source/gen/include/aidl/android/hardware/light/FlashMode.h', '54b0ac0bc38d95864ad2132baeff80210d0a0136affac5399b13aab72299a9c1'],
  ['vndk30Headers', 'arm64/include/generated-headers/hardware/interfaces/light/aidl/android.hardware.light-ndk_platform-source/gen/include/aidl/android/hardware/light/BrightnessMode.h', '015e02f95951ccc2243d373f86c3271d7d360f7ffbfcaaac44a2d8c4273bc4b5'],
  ['vndk30Headers', 'arm64/include/generated-headers/hardware/interfaces/light/aidl/android.hardware.light-ndk_platform-source/gen/android/hardware/light/ILights.cpp', '2e4f9f5c6f9c414cda19cc63e9e945bfeb8ace711c8f477709370c5baef1a29a'],
  ['vndk30Headers', 'arm64/include/generated-headers/hardware/interfaces/light/aidl/android.hardware.light-ndk_platform-source/gen/android/hardware/light/HwLight.cpp', '8f3e9857825b2785324f9194a61aa7d209ebd48968318aa7bc1f15fa91dc4c22'],
  ['vndk30Headers', 'arm64/include/generated-headers/hardware/interfaces/light/aidl/android.hardware.light-ndk_platform-source/gen/android/hardware/light/HwLightState.cpp', 'c797228728db2417224ded0869556b5d3c0e71fa1fbb00289a3299d866d74049'],
  ...Object.entries(qCxx.anchors).map(([member, hash]) => ['libcxxQ', member, hash]),
  ...Object.entries(snapshotHeaderAnchors).map(([member, hash]) => ['vndk30Headers', `arm64/include/${member}`, hash]),
  ...Object.entries(compilerRt.anchors).map(([member, hash]) => ['compilerRt', member, hash]),
  ...Object.entries(privateLoaderSource.anchors).map(([member, hash]) => ['privateLoaderR', member, hash]),
  ...Object.entries(qBuild.anchors).map(([member, hash]) => ['qBuild', member, hash]),
  ...Object.entries(qCompiler.anchors).map(([member, hash]) => ['qCompiler', member, hash]),
  ...Object.entries(qLlvm.anchors).map(([member, hash]) => ['qLlvm', member, hash]),
];

export async function fetchSourceResponse(url, { fetcher = fetch, wait = delay } = {}) {
  let failure;
  for (let attempt = 0; attempt < 4; ++attempt) {
    try {
      const response = await fetcher(url, { signal: AbortSignal.timeout(30000) });
      if (response.ok || ![429, 500, 502, 503, 504].includes(response.status)) return response;
      failure = new Error(`Pinned source request HTTP ${response.status}: ${url}`);
      const retryAfter = response.headers?.get('retry-after');
      const seconds = /^\d+$/.test(retryAfter ?? '') ? Math.min(8, Number(retryAfter)) : attempt + 1;
      await response.body?.cancel();
      if (attempt !== 3) await wait(seconds * 1000);
    } catch (error) {
      failure = error;
      if (attempt !== 3) await wait((attempt + 1) * 1000);
    }
  }
  throw failure;
}

async function pinnedSource(source, fetcher) {
  const pin = pins[source[0]];
  const url = `https://android.googlesource.com/${pin.repository}/+/${pin.revision}/${source[1]}?format=TEXT`;
  const response = await fetchSourceResponse(url, { fetcher });
  if (!response.ok) throw new Error(`Pinned source fetch failed (${response.status}): ${source[1]}`);
  const bytes = Buffer.from(await response.text(), 'base64');
  const actual = sha256(bytes);
  if (actual !== source[2]) throw new Error(`Pinned source checksum differs: ${source[1]}`);
  return { repository: pin.repository, revision: pin.revision, path: source[1], bytes: bytes.length, sha256: actual };
}

export async function verifySourcePins(fetcher = fetch) {
  const revisions = await Promise.all(Object.entries(pins).map(async ([name, pin]) => {
    const response = await fetchSourceResponse(`https://android.googlesource.com/${pin.repository}/+/${pin.revision}?format=JSON`, { fetcher });
    if (!response.ok) throw new Error(`Pinned repository revision unavailable: ${name}`);
    const text = (await response.text()).replace(/^\)\]\}'\s*/, '');
    const metadata = JSON.parse(text);
    if (metadata.commit !== pin.revision || metadata.tree !== pin.tree) throw new Error(`Pinned repository tree differs: ${name}`);
    return { name, repository: pin.repository, revision: metadata.commit, tree: metadata.tree };
  }));
  const files = [];
  for (let offset = 0; offset < sourceFiles.length; offset += 4) {
    const chunk = await Promise.allSettled(sourceFiles.slice(offset, offset + 4).map(source => pinnedSource(source, fetcher)));
    for (const entry of chunk) {
      if (entry.status === 'rejected') throw entry.reason;
      files.push(entry.value);
    }
  }
  return { revisions, files };
}

export const closedGates = Object.freeze({
  binderDriverIpcTested: false,
  frameworkHalTested: false,
  halInstalledInRom: false,
  installedInRom: false,
  serviceExecuted: false,
  fullRomNamespaceValidated: false,
  vintfCompatibilityValidated: false,
  selinuxPolicyValidated: false,
  readyToPackage: false,
  readyToFlash: false,
  deviceBootTested: false,
  bootValidated: false,
  phonePartitionsWritten: false,
});

export async function run() {
  assertCrossBuildHost();
  const report = { schema: 1, status: 'blocked-prerequisite', sourcesVerified: false,
    actualGeneratedBindingsCompiled: false, androidTranslationUnitsCompiled: false, binderIpcTested: false, coreHostTestPassed: false,
    actualGeneratedBindingScope: 'AIDL V1 implementation sources; HIDL 2.0 generated headers are type-checked and its stock compiled provider is used for optional linking',
    stockLightsServiceElfFetched: false, historicalApi29, historicalApi30, api29RejectionControlsPassed: false,
    qBionicImportsValidated: false, mixedRuntimeLinkAuditsPassed: false, arm64BaselineAtomicsValidated: false, ...closedGates };
  let failure;
  let binary;
  try {
    report.sourceVerification = await verifySourcePins();
    report.sourcesVerified = true;
    const fixture = path.join(project, 'tests/hal-light-adapter-fixtures/vayu-lights-elf.json');
    report.stockProviderEvidence = JSON.parse(fs.readFileSync(fixture, 'utf8'));
    binary = path.join(output, 'hal-light-host-contract-test');
    fs.mkdirSync(output, { recursive: true });
    execFileSync('g++', ['-std=c++17', '-Wall', '-Wextra', '-Werror', '-pedantic',
      path.join(project, 'compat/hal-light-adapter/core.cpp'),
      path.join(project, 'tests/hal-light-adapter.cpp'), '-o', binary], { stdio: 'pipe' });
    const result = spawnSync(binary, [], { encoding: 'utf8', timeout: 10000 });
    if (result.error || result.status !== 0 || result.signal) throw new Error(`Host contract test failed: ${result.error?.message ?? result.signal ?? result.status}`);
    report.coreHostTestPassed = true;
    report.hostTestBoundary = 'Real adapter translation core compiled and exercised with stateful fake Backend/Connector objects; no Binder calls, AIDL fake service, HIDL fake service, or Binder IPC.';
    report.androidCrossBuild = await crossBuild({ project, reports: output });
    report.androidTranslationUnitsCompiled = report.androidCrossBuild.androidTranslationUnitsCompiled;
    report.actualGeneratedBindingsCompiled = report.androidCrossBuild.actualGeneratedBindingsCompiled;
    report.api29RejectionControlsPassed = report.androidCrossBuild.api29RejectionControlsPassed;
    report.qBionicImportsValidated = report.androidCrossBuild.qBionicImportsValidated;
    report.mixedRuntimeLinkAuditsPassed = report.androidCrossBuild.mixedRuntimeLinkAuditsPassed;
    report.arm64BaselineAtomicsValidated = report.androidCrossBuild.arm64BaselineAtomicsValidated;
    report.status = report.androidTranslationUnitsCompiled && report.actualGeneratedBindingsCompiled
      ? report.api29RejectionControlsPassed && report.mixedRuntimeLinkAuditsPassed
        ? 'api30-mixed-runtime-compile-and-link-audits-passed-no-service-execution'
        : 'api30-compiled-mixed-runtime-link-audits-incomplete'
      : 'android-cross-compile-incomplete';
    if (!report.androidTranslationUnitsCompiled || !report.actualGeneratedBindingsCompiled) failure = 'Android cross-compile incomplete; inspect android-cross-build.json and per-unit compiler logs';
    else if (!report.api29RejectionControlsPassed) failure = 'Original API29 rejection controls were not reproduced with all three exact availability errors';
    else if (!report.mixedRuntimeLinkAuditsPassed) failure = 'The API30 diagnostic has unresolved selected-provider, core Q/private-loader, static-input or final ELF audits; weak newer-Bionic imports remain blockers';
  } catch (error) {
    failure = String(error?.message ?? error);
    report.status = !report.sourcesVerified ? 'blocked-source-or-runner-prerequisite'
      : report.coreHostTestPassed ? 'blocked-android-cross-build' : 'host-contract-test-failed';
  }
  if (binary) fs.rmSync(binary, { force: true });
  report.error = failure ?? null;
  fs.mkdirSync(output, { recursive: true });
  fs.writeFileSync(path.join(output, 'hal-light-adapter.json'), JSON.stringify(report, null, 2));
  const summary = `# Lights HIDL-to-AIDL adapter source/compile check\n\n- Result: ${report.status}\n- Original API29 run: ${historicalApi29.run}, wrapper/generated/service compile failed; host core and both core objects passed\n- Prior API30 run: ${historicalApi30.run}, both ABIs linked but strict runtime audits failed; no execution\n- API29 availability rejection controls reproduced: ${report.api29RejectionControlsPassed}\n- Pinned source files verified: ${report.sourceVerification?.files.length ?? 0}\n- Real translation-core host contract tests passed: ${report.coreHostTestPassed}\n- Compile profile: API30 platform headers with selected R service libraries, Q libc++ and core bionic, separately audited R private loader proxy; API29 CRT, diagnostic only\n- Android core/wrapper/service compiled for both ABIs: ${report.androidTranslationUnitsCompiled}\n- Real generated AIDL binding sources compiled for both ABIs: ${report.actualGeneratedBindingsCompiled}\n- Strict core Q/private-loader checks for all strong/weak Bionic imports passed: ${report.qBionicImportsValidated}\n- Real-library link, static-input provenance and strict transitive/final audits passed both ABIs: ${report.mixedRuntimeLinkAuditsPassed}\n- Binder driver IPC tested: ${report.binderDriverIpcTested}\n- HAL installed in ROM/device tested/package-ready: false\n${report.androidCrossBuild?.results?.map(item => `- ${item.arch}: R Binder API30 exports=${item.binder30Preflight?.passed ?? false}, translation units=${item.translationUnitsCompiled ?? false}, generated AIDL=${item.generatedBindingsCompiled ?? false}, linked=${item.linked}, final closure=${item.executableDependencyAudit?.passed ?? false}, private loader=${item.privateLoaderProxyAudit?.passed ?? false}, static definitions explained=${item.objectLinkResolution?.explained.length ?? 0}${item.linkBlocker || item.compileBlocker ? `; ${item.linkBlocker ?? item.compileBlocker}` : ''}`).join('\n') ?? ''}\n${failure ? `- Blocker: ${failure}\n` : '- The service was never executed. Read android-cross-build.json for real selected-provider link and per-requester ABI/symbol gaps; compiling/linking does not validate ROM service integration or IPC.\n'}`;
  const atomicControls = report.androidCrossBuild?.results?.find(item => item.arch === 'arm64')?.atomicCodegenControls;
  const finalSummary = `${summary}- ARM64 code generation: explicit -march=armv8-a -mno-outline-atomics; all availability and strong/weak Q audits retained\n- API29/API30 atomic IR, baseline LDXR/STXR ordering and default-probe rejection controls passed: ${atomicControls?.passed ?? false}\n- ARM64 baseline controls and actual final service CPU-probe exclusion passed: ${report.arm64BaselineAtomicsValidated}\n`;
  fs.writeFileSync(path.join(output, 'summary.md'), finalSummary);
  console.log(finalSummary);
  if (failure) process.exitCode = 1;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  run().catch(error => { console.error(error.stack); process.exitCode = 1; });
}
