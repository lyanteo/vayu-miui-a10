// Exact read-only dependencies reviewed in freeze 8qSaB8. Verify all project
// bytes BEFORE dynamic import; do not silently adopt another owner's changes.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash } from 'node:crypto';

export const reviewedHelpers = Object.freeze({
  'hal-light-adapter-cross-build.mjs': 'f6714a9820d8e8af94d51a6179b051fc6ee7975c8624bfbc228ce92c62e67883',
  'hal-light-adapter-runner.mjs': '62a47d6d3df437d994ac3e46be877af4489448f238a197c3e5bce0d3b1b58325',
  'cache.mjs': 'cc36148f9826bfa07b8074831902810d04e3a467169149258e2306250acf00b9',
  'native-audit.mjs': '272b7b3499629d84038b00a4a260c47394a9346c78fbd1b5258ad67c8933c550',
  'prepare-runtime-inputs.mjs': '18813c9c1a4b9bbb7d9265a3e0568b74bf5ac7df8c9e5b2aa354393f6a612097',
  'prepare-vintf-inputs.mjs': '7808d6125265aee47a7afbd20493e8e2847dc12f0fc42f9a5c9950b9400c4b8d',
  'stream-ota.mjs': 'aef2e654f6847b0b54a4bf36a60e2e47942f8fd25b0d5169067c5f9421de124d',
});
// Full evaluated project import graph, reviewed as source. Built-in node:*
// modules are outside the project graph. These immutable byte bindings cover
// every static and dynamic project import before ANY shared module evaluates.
export const reviewedImportClosure = Object.freeze({
  'hal-light-adapter-cross-build.mjs': ['native-audit.mjs', 'prepare-runtime-inputs.mjs', 'prepare-vintf-inputs.mjs'],
  'hal-light-adapter-runner.mjs': ['hal-light-adapter-cross-build.mjs'],
  'cache.mjs': [],
  'native-audit.mjs': ['cache.mjs', 'stream-ota.mjs'],
  'prepare-runtime-inputs.mjs': ['cache.mjs', 'native-audit.mjs'],
  'prepare-vintf-inputs.mjs': ['cache.mjs', 'native-audit.mjs'],
  'stream-ota.mjs': [],
});
export function verifyReviewedHelpers(directory = path.dirname(fileURLToPath(import.meta.url))) {
  const result = [];
  for (const [member, expected] of Object.entries(reviewedHelpers)) {
    const filename = path.join(directory, member), stat = fs.lstatSync(filename);
    if (!stat.isFile() || fs.realpathSync(filename) !== filename) throw new Error(`Reviewed Power helper alias rejected: ${member}`);
    const sha256 = createHash('sha256').update(fs.readFileSync(filename)).digest('hex');
    if (sha256 !== expected) throw new Error(`Power requires independent review of changed helper bytes: ${member}`);
    result.push({ member, sha256, bytes: stat.size });
  }
  for (const [member, imports] of Object.entries(reviewedImportClosure)) {
    if (!Object.hasOwn(reviewedHelpers, member) || imports.some(item => !Object.hasOwn(reviewedHelpers, item))) throw new Error('Power helper evaluated import closure is not completely bound');
  }
  return result;
}
export async function captureReviewedHelpers(ledger, directory = path.dirname(fileURLToPath(import.meta.url))) {
  const evidence = verifyReviewedHelpers(directory);
  for (const item of evidence) await ledger.capture(path.join(directory, item.member), item.sha256);
  return evidence;
}
export const reviewedHelperEvidence = Object.freeze(verifyReviewedHelpers());
const modules = await Promise.all([
  import('./hal-light-adapter-cross-build.mjs'), import('./hal-light-adapter-runner.mjs'),
  import('./cache.mjs'), import('./prepare-runtime-inputs.mjs'), import('./prepare-vintf-inputs.mjs'),
]);
export const { ndkRevision, targets, compileArguments, manualLinkArguments, inspectElfIdentity,
  collectIncludeRoots, parseDepfile, parseArchiveExtractions, selectRuntimeCandidates,
  verifyBinder30Exports, verifyPrivateLoaderProxy, auditQbionicImports, qBionicPins,
  qCxxProviderPins, ndkLinkPins, evaluateApi29Control, atomicControlSource,
  evaluateAtomicCodegen, evaluateAtomicLinkPair, qCxx, snapshotPin, snapshotHeaderAnchors,
  compilerRt, qBuild, qCompiler, qLlvm, privateLoaderSource } = modules[0];
export const { fetchSourceResponse } = modules[1];
export const { fileHash, extractorKey, readVendorCache, vendorCacheDirectory } = modules[2];
export const { runtimeRoot, verifiedRuntimeInputs } = modules[3];
export const { vintfRoot, verifiedVintfInputs } = modules[4];
