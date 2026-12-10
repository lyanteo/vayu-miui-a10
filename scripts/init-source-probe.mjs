import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Output, Integrity, confinedOutput, noSymlinks, readBounded, sha256, jsonBytes } from '../compat/selinux-q-platform-build/io.mjs';
import { boundedSourceFetch, collectSources } from '../compat/selinux-q-platform-build/init-source-probe.mjs';

const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
export const pinPath = path.join(project, 'compat/selinux-q-platform-build/init-source-pins.json');
export const pins = JSON.parse(readBounded(pinPath, 64 * 1024));

export function requireHosted(env = process.env, platform = process.platform, arch = process.arch, cwd = process.cwd()) {
  if (platform !== 'linux' || arch !== 'x64' || env.RUNNER_OS !== 'Linux' || env.GITHUB_ACTIONS !== 'true'
      || env.RUNNER_ENVIRONMENT !== 'github-hosted' || env.GITHUB_REPOSITORY !== 'lyanteo/vayu-miui-a10'
      || env.GITHUB_WORKSPACE !== project || cwd !== project) throw new Error('Init source collection requires the selected GitHub-hosted Linux x64 workspace');
  noSymlinks(project, { directory: true });
}

export function parseOptions(args) {
  if (args.length !== 2 || args[0] !== '--out' || !path.isAbsolute(args[1]) || args[1] !== path.resolve(args[1])) throw new Error('Expected exactly --out with a canonical absolute path');
  return { out: args[1] };
}

export function closedGates() {
  return { generatorExecuted: false, generatedFilesProduced: false, generatedHeaderStubs: false,
    nativeBuildExecuted: false, libselinuxRebuilt: false, initSyntaxProbesExecuted: false,
    fullQInitBuildValidated: false, fullAndroidPlatformConsumerBuild: false, consumersRelinked: false,
    completeInitIncludeClosure: false, completeInitLinkProviderClosure: false,
    abiValidatedForRom: false, miuiEquivalenceValidated: false, sourcePatchIntegratedInRom: false,
    policyLoadValidated: false, strictPolicyGate: false, historicalNeverallowSolved: false,
    androidElfExecution: false, romIntegrationValidated: false, romNamespaceValidated: false,
    readyToPackage: false, readyToFlash: false, safeBootPathValidated: false, deviceBootTested: false,
    phonePartitionsWritten: false, currentPhoneSelinuxChanged: false };
}

export function finishReport(report, integrity, treeValidated) {
  const collectionCompleted = !report.error && !!report.collection && integrity.unchanged && treeValidated;
  return { ...report, ...closedGates(), collectionCompleted, inputIntegrityUnchanged: integrity.unchanged,
    outputTreeValidated: treeValidated,
    status: collectionCompleted ? 'complete-source-collection-generated-source-proof-pending' : 'blocked-source-collection',
    unresolvedProof: ['Q aprotoc executable and transitive host provider identities have not been established',
      'subcontext and persistent_properties pb.h/pb.cc have not been generated',
      'the original and patched init syntax probes have not been rerun',
      'complete init include, generated sysprop and static/dynamic link provider closure remain unproved',
      'complete Q init build, MIUI equivalence, policy load and boot remain unproved'] };
}

export async function main(args = process.argv.slice(2)) {
  // Before output allocation, source network access, or opening any external input.
  requireHosted();
  const options = parseOptions(args), root = confinedOutput(options.out);
  fs.mkdirSync(root, { mode: 0o700 });
  for (const name of ['evidence', 'reports']) fs.mkdirSync(path.join(root, name), { mode: 0o700 });
  const output = new Output(path.join(root, 'evidence'), { bytes: 32 * 1024 * 1024, files: 2400, fileBytes: 4 * 1024 * 1024 });
  const reports = new Output(path.join(root, 'reports'), { bytes: 4 * 1024 * 1024, files: 8, fileBytes: 2 * 1024 * 1024 });
  const integrity = new Integrity(), network = boundedSourceFetch();
  let report = { schema: 1, run: process.env.GITHUB_RUN_ID ?? null, ...closedGates(),
    observedBuild: pins.observedBuild, historical: { neverallowStatementsInStock: 5350, neverallowConflictChecks: 16,
      conflictingCandidateAllows: 8, unresolved: true }, collection: null, error: null };
  let failure, treeValidated = false;
  try {
    for (const member of ['compat/selinux-q-platform-build/init-source-pins.json', 'compat/selinux-q-platform-build/init-source-probe.mjs',
      'scripts/init-source-probe.mjs', 'compat/selinux-q-platform-build/sources.mjs', 'compat/selinux-q-platform-build/io.mjs']) integrity.add(path.join(project, member), 256 * 1024);
    report.collection = await collectSources(output, integrity, pins, network.fetchBytes);
  } catch (error) { failure = error; report.error = error.message.slice(0, 4096); }
  try { output.scan(); treeValidated = !output.failed; }
  catch (error) { failure ??= error; report.error ??= error.message.slice(0, 4096); }
  const finalIntegrity = integrity.check();
  report = finishReport({ ...report, network: network.stats() }, finalIntegrity, treeValidated);
  // The independent report writer can retain a source/output-budget failure.
  reports.write('init-source-probe.json', jsonBytes(report));
  reports.write('input-integrity.json', jsonBytes(finalIntegrity));
  reports.write('summary.md', `# Q init source collection\n\nStatus: ${report.status}.\n\n`
    + `Authenticated collection complete: ${report.collectionCompleted}. Observed run 48609271085 remains 0/8 init syntax probes.\n\n`
    + 'This lane collects pinned source headers, both proto inputs, and the complete Q aprotoc source target. Commands in the generation plan are prepared only. No generator, compiler, libselinux build or Android executable runs.\n\n'
    + 'Generated sources, complete init/header/provider closure, policy load and boot remain unproved. Historical neverallow 5350/16/8 is unresolved; all ROM/package/flash/device gates remain false.\n');
  if (failure) reports.write('error.txt', `${report.error}\n`);
  reports.scan();
  if (!report.collectionCompleted) throw failure ?? new Error('Init source collection incomplete or inputs changed');
  return report;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch(error => { console.error(error.message); process.exitCode = 1; });
}
