import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { assertHosted, assertWork, project, InputLedger, crossBuild, precedent, compactAuditEvidence, boundedEvidenceRows } from './hal-power-adapter-cross-build.mjs';
import { verifySourcePins } from './hal-power-adapter-sources.mjs';
import { finalizeReportPair, confirmedPair } from './hal-power-adapter-output.mjs';
import { captureReviewedHelpers } from './hal-power-adapter-reviewed-helpers.mjs';

export const closedGates = Object.freeze({
  serviceExecuted: false, binderDriverIpcTested: false, remoteAidlGuestTested: false,
  qHidlManagerGuestTested: false, frameworkHalTested: false, installedInRom: false,
  fullRomNamespaceValidated: false, vintfCompatibilityValidated: false, selinuxPolicyValidated: false,
  readyToPackage: false, readyToInstall: false, readyToFlash: false, deviceBootTested: false,
  bootValidated: false, phonePartitionsWritten: false,
});
export function blockedReport(status = 'blocked-prerequisite') {
  return { schema: 1, status, sourcesVerified: false, coreHostControlsPassed: false,
    androidTranslationUnitsCompiled: false, actualGeneratedBindingsCompiled: false,
    bothAbiDiagnosticChecksPassed: false, sourceInputsUnchanged: false, precedent,
    historicalNeverallow: { statements: 5350, conflictChecks: 16, conflictingAllows: 8, solved: false },
    errors: [], ...closedGates };
}
const boundedError = error => String(error?.stack ?? error).slice(-8192);
export function closeDiagnostic(report, reason) {
  report.status = 'blocked-diagnostic-checks';
  report.bothAbiDiagnosticChecksPassed = false;
  if (reason) report.errors.push(boundedError(reason));
  Object.assign(report, closedGates);
  return report;
}
export function summary(report) {
  const count = value => Array.isArray(value) ? value.length : value?.count ?? 'unrecorded';
  const fact = value => value ?? 'unrecorded';
  const stages = ['binder30Preflight', 'providerClosure', 'stockBindingClosure', 'objectClosure', 'objectLinkResolution',
    'finalClosure', 'privateLoaderProxyAudit', 'strictStaticClosure', 'baselineFinal'];
  const abiSummary = (report.androidCrossBuild?.results ?? []).slice(0, 2).map(item => {
    const stageFacts = stages.map(key => `${key}=${fact(item[key]?.passed)}`).join(', ');
    const gaps = stages.filter(key => item[key]).map(key => `${key}: symbol=${count(item[key].symbolGaps)}, remaining=${count(item[key].remainingGaps)}, dependencies=${count(item[key].missingDependencies)}, evidence=${count(item[key].evidenceFailures)}`).join('; ');
    const q = ['object', 'transitive', 'static', 'final'].map(role => `${role}=${fact(item.qBionicAudits?.[role]?.passed)} (gaps=${count(item.qBionicAudits?.[role]?.gaps)})`).join(', ');
    return `- ${item.arch}: units=${fact(item.translationUnitsCompiled)}, generated=${fact(item.generatedBindingsCompiled)}, API29 controls=${fact(item.api29RejectionControlsPassed)}, linked=${fact(item.linked)}, static inputs=${fact(item.staticLinkEvidence?.allInputsVerified)}, atomics=${fact(item.atomics?.passed)}; ${stageFacts}\n`
      + `- ${item.arch} recorded gap counts: ${gaps || 'unrecorded'}\n- ${item.arch} Q bionic stages: ${q}\n`
      + (item.error ? `- ${item.arch} error: ${String(item.error).split('\n')[0].slice(0, 1024)}\n` : '');
  }).join('');
  return `# Power HIDL 1.0–1.3 to AIDL V1 diagnostic\n\n`
    + `- Result: ${report.status}\n- Exact pinned contracts/generated files verified: ${report.sourcesVerified}\n`
    + `- Real C++ core host controls: ${report.coreHostControlsPassed}\n`
    + `- Actual Android core/wrapper/service compiled both ABIs: ${report.androidTranslationUnitsCompiled}\n`
    + `- Official generated AIDL V1 source compiled both ABIs: ${report.actualGeneratedBindingsCompiled}\n`
    + `- Both-ABI diagnostic checks: ${report.bothAbiDiagnosticChecksPassed}\n`
    + `- Recorded source/cache/CRT inputs unchanged: ${report.sourceInputsUnchanged}\n`
    + `- Profile: API30 declarations; API29 CRT, Q std::__1/bionic; real R Binder/logging/private loader; ARM64 baseline atomics\n`
    + `- Stock Power service and actual binding closure: ${fact(report.androidCrossBuild?.stockPowerService?.passed)}\n`
    + (report.androidCrossBuild?.error ? `- Cross-build error: ${String(report.androidCrossBuild.error).split('\n')[0].slice(0, 1024)}\n` : '')
    + (report.omittedOversizedDiagnostic ? `- Partial diagnostic: original ${report.omittedOversizedDiagnostic.bytes} bytes, SHA-256 ${report.omittedOversizedDiagnostic.sha256}; details omitted, no success established\n` : '')
    + abiSummary
    + (report.inputIntegrity?.partial ? `- Partial input integrity: passed=${fact(report.inputIntegrity.passed)}, checked=${fact(report.inputIntegrity.checked)}, failure count=${fact(report.inputIntegrity.failureCount)}, failure examples=${report.inputIntegrity.failures.length}; full input rows omitted\n` : '')
    + `- Native service execution, both guest/manager gates, ROM install, package, flash, device boot: false\n`
    + `- Historical neverallow 5350/16/8 remains unresolved.\n`
    + (report.errors.length ? `- Blockers: ${report.errors.map(item => item.split('\n')[0]).join('; ').slice(0, 8192)}\n` : '')
    + `\nAIDL setters are oneway: accepted dispatch does not prove policy or hardware completion. No sleep counters are exposed. No image install wiring or runtime proof is provided.\n`;
}
// Both final files are rewritten as blocked after *any* output error, including
// a writer that wrote success bytes then threw. Bound retries and leave a
// nonzero result if storage cannot retain a trustworthy pair.
export function writeReports(report, directory, options = {}) {
  const encode = value => {
    let text = JSON.stringify(value, null, 2) + '\n';
    if (Buffer.byteLength(text) > 4 * 1024 * 1024) {
      const originalBytes = Buffer.byteLength(text), originalSha256 = createHash('sha256').update(text).digest('hex');
      closeDiagnostic(value, 'Power JSON report exceeds its 4 MiB bound; oversized details omitted from the bounded failure report');
      // Bound the failure pair itself. Preserve pass/fail facts and integrity
      // failure details, but never retain an old success JSON on overflow.
      value.omittedOversizedDiagnostic = { bytes: originalBytes, sha256: originalSha256 };
      value.androidCrossBuild = compactAuditEvidence(value.androidCrossBuild, { partial: true });
      if (Array.isArray(value.inputIntegrity?.results)) {
        const { results, passed, checked } = value.inputIntegrity;
        const failures = results.filter(item => item.unchanged !== true), bounded = boundedEvidenceRows(failures, 32);
        value.inputIntegrity = { passed, checked, partial: true, unchangedCount: results.length - failures.length, failureCount: failures.length,
          failures: bounded.examples, failureExamplesOmitted: bounded.examplesOmitted, resultsOmitted: results.length,
          resultsSha256: createHash('sha256').update(JSON.stringify(results)).digest('hex') };
      } else if (value.inputIntegrity && Array.isArray(value.inputIntegrity.failures)) {
        const integrity = value.inputIntegrity, bounded = boundedEvidenceRows(integrity.failures, 32);
        value.inputIntegrity = { ...integrity, partial: true, failures: bounded.examples,
          failureExamplesOmitted: integrity.failureExamplesOmitted ?? bounded.examplesOmitted };
      }
      text = JSON.stringify(value, null, 2) + '\n';
      if (Buffer.byteLength(text) > 4 * 1024 * 1024) throw new Error('Even blocked Power report exceeds its bound');
    }
    return text;
  };
  return finalizeReportPair(report, directory, { ...options, close: closeDiagnostic,
    render: value => ({ 'hal-power-adapter.json': encode(value), 'summary.md': summary(value) }) });
}
export function prepareOutput(directory) {
  assertHosted({ output: directory });
  fs.mkdirSync(directory, { recursive: true });
  if (fs.realpathSync(directory) !== directory || !fs.lstatSync(directory).isDirectory()) throw new Error('Report root alias rejected');
  for (const member of fs.readdirSync(directory)) {
    const filename = path.join(directory, member);
    const stat = fs.lstatSync(filename);
    if (!stat.isFile() || stat.nlink !== 1 || fs.realpathSync(filename) !== filename) throw new Error('Report outputs must contain regular files only');
    // Dedicated task directory may be reused after a workflow prerequisite
    // fallback. Truncate old text findings so none can masquerade as new work.
    fs.unlinkSync(filename);
  }
}
export async function hostControls({ reports, work, ledger }) {
  assertHosted({ output: reports }); assertWork(work);
  const source = path.join(project, 'compat/hal-power-adapter/core.cpp');
  const header = path.join(project, 'compat/hal-power-adapter/core.h');
  const control = path.join(project, 'tests/hal-power-adapter.cpp');
  for (const filename of [source, header, control]) await ledger.capture(filename);
  const binary = path.join(work, 'power-core-host-controls');
  const args = ['-std=c++17', '-Wall', '-Wextra', '-Werror', '-pedantic', '-pthread',
    '-fsanitize=address,undefined', '-fno-omit-frame-pointer', source, control, '-o', binary];
  const compiler = spawnSync('g++', args, { encoding: 'utf8', timeout: 60000, maxBuffer: 256 * 1024 });
  const compileLog = `${compiler.stdout ?? ''}${compiler.stderr ?? ''}${compiler.error?.message ?? ''}`;
  fs.writeFileSync(path.join(reports, 'host-compile.txt'), compileLog.slice(-65536));
  if (compiler.status !== 0 || compiler.error || compiler.signal || compileLog.length > 65536) throw new Error('Real C++ host core controls did not compile; see host-compile.txt');
  const execution = spawnSync(binary, [], { encoding: 'utf8', timeout: 10000, maxBuffer: 65536,
    env: { ...process.env, ASAN_OPTIONS: 'detect_leaks=1:halt_on_error=1', UBSAN_OPTIONS: 'halt_on_error=1' } });
  const log = `${execution.stdout ?? ''}${execution.stderr ?? ''}${execution.error?.message ?? ''}`;
  fs.writeFileSync(path.join(reports, 'host-controls.txt'), log.slice(-65536));
  if (execution.status !== 0 || execution.error || execution.signal || !/^power-core-controls-passed checks=\d+\s*$/.test(log)) throw new Error('Real C++ host core controls failed; see host-controls.txt');
  return { passed: true, checks: Number(log.match(/checks=(\d+)/)[1]), sourceSha256: createHash('sha256').update(fs.readFileSync(source)).digest('hex'),
    sanitizer: 'ASAN+UBSAN', boundary: 'Stateful fake Backend/Connector over the same core; callback lifetime helper; no Android, Binder or hardware calls' };
}

// Injection exists to control failure finalization with small local text
// fixtures; production entry always supplies the real guard/implementations.
export async function runDiagnostic({ reports, guard = () => assertHosted({ output: reports }),
  prepare = prepareOutput, sources = () => verifySourcePins({ guard }), host = hostControls,
  android = crossBuild, ledger = new InputLedger(), makeWork = () => fs.mkdtempSync(path.join(process.env.RUNNER_TEMP, 'hal-power-adapter-work-')),
  cleanup = work => fs.rmSync(work, { recursive: true, force: true }), writer = writeReports } = {}) {
  guard(); // No operational I/O above this boundary.
  prepare(reports);
  const report = blockedReport();
  const initial = writer(report, reports);
  if (!initial.passed) return { report, passed: false, outputFinalization: initial };
  let work;
  try {
    const members = ['roms.json', 'tests/hal-power-adapter.cpp',
      ...['core.h', 'core.cpp', 'android.h', 'android.cpp', 'service.cpp', 'Android.bp',
        'vayu_power_hidl_to_aidl_bridge.rc', 'vayu_power_hidl_to_aidl_bridge.xml'].map(name => `compat/hal-power-adapter/${name}`),
      ...['hal-power-adapter-runner.mjs', 'hal-power-adapter-sources.mjs', 'hal-power-adapter-cross-build.mjs',
        'hal-power-adapter-output.mjs', 'hal-power-adapter-elf.mjs', 'hal-power-adapter-reviewed-helpers.mjs',
      ].map(name => `scripts/${name}`)];
    for (const member of members) await ledger.capture(path.join(project, member));
    report.reviewedHelperImportClosure = await captureReviewedHelpers(ledger);
    report.sourceVerification = await sources(); report.sourcesVerified = true;
    work = makeWork();
    report.hostControls = await host({ reports, work, ledger }); report.coreHostControlsPassed = report.hostControls.passed === true;
    if (!report.coreHostControlsPassed) throw new Error('Real C++ host controls did not pass');
    report.androidCrossBuild = await android({ reports, work, ledger });
    const abis = report.androidCrossBuild.results ?? [];
    report.androidTranslationUnitsCompiled = abis.length === 2 && abis.every(item => item.translationUnitsCompiled);
    report.actualGeneratedBindingsCompiled = abis.length === 2 && abis.every(item => item.generatedBindingsCompiled);
    report.bothAbiDiagnosticChecksPassed = report.androidCrossBuild.checksPassed === true;
    if (!report.bothAbiDiagnosticChecksPassed) throw new Error('Both-ABI actual Power compile/provider/static/final/stock-service checks incomplete; inspect androidCrossBuild');
  } catch (error) {
    if (error.partialSourceVerification) report.sourceVerification = error.partialSourceVerification;
    closeDiagnostic(report, error);
  } finally {
    // Rehash even on download/compile/closure exceptions. Never retain a pass
    // status if input finalization or owned temporary cleanup subsequently fails.
    try { report.inputIntegrity = await ledger.rehash(); report.sourceInputsUnchanged = report.inputIntegrity.passed === true; }
    catch (error) { closeDiagnostic(report, error); }
    if (!report.sourceInputsUnchanged) closeDiagnostic(report, 'Input rehash did not prove every recorded source unchanged');
    if (work) {
      try { cleanup(work); report.temporaryCleanupPassed = true; }
      catch (error) { report.temporaryCleanupPassed = false; closeDiagnostic(report, error); }
    }
  }
  if (report.errors.length === 0 && report.bothAbiDiagnosticChecksPassed && report.sourceInputsUnchanged) report.status = 'both-abi-diagnostic-checks-passed-no-runtime-proof';
  else closeDiagnostic(report);
  const output = writer(report, reports);
  return { report, outputFinalization: output, passed: output.passed && report.errors.length === 0 && report.bothAbiDiagnosticChecksPassed };
}
export async function ensureReports() {
  const reports = path.join(process.env.RUNNER_TEMP ?? '', 'hal-power-adapter-reports');
  assertHosted({ output: reports });
  const retained = confirmedPair(reports, { validate: (report, text) => Object.entries(closedGates).every(([key, value]) => report[key] === value)
    && text === summary(report) });
  if (retained.passed) return;
  fs.mkdirSync(reports, { recursive: true });
  if (fs.realpathSync(reports) !== reports || !fs.lstatSync(reports).isDirectory()) throw new Error('Report root alias rejected');
  const result = writeReports(blockedReport('blocked-workflow-prerequisite'), reports);
  if (!result.passed) throw new Error(`Unable to confirm both prerequisite failure reports: ${JSON.stringify(result).slice(0, 8192)}`);
}
if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  const action = process.argv[2] ?? 'run';
  const promise = action === 'ensure-reports' ? ensureReports() : action === 'run'
    ? runDiagnostic({ reports: path.join(process.env.RUNNER_TEMP ?? '', 'hal-power-adapter-reports') }).then(result => {
      if (result.outputFinalization?.complete === false || result.outputFinalization?.removalFailures.length) console.error(JSON.stringify(result.outputFinalization).slice(0, 16384));
      console.log(summary(result.report)); if (!result.passed) process.exitCode = 1;
    }) : Promise.reject(new Error('Expected run or ensure-reports'));
  promise.catch(error => { console.error(boundedError(error)); process.exitCode = 1; });
}
