import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { pins, sourceFiles, reviewedHelpers, helperImportClosureEvidence, snapshotProjectIntegrity } from './hal-vibrator-adapter-pins.mjs';
import { project, assertRealRunner, prepareOutput, crossBuild } from './hal-vibrator-adapter-cross-build.mjs';
const { runtimeRoot, verifiedRuntimeInputs, vintfRoot, verifiedVintfInputs } = reviewedHelpers;

const digest = bytes => createHash('sha256').update(bytes).digest('hex');
export const closedGates = Object.freeze({
  serviceExecuted: false, nativeAndroidExecuted: false, nativeRuntimeValidated: false, readyForNativeTest: false, remoteAidlGuestTested: false,
  hidlManagerGuestTested: false, binderDriverIpcTested: false, frameworkHalTested: false,
  hardwareTested: false, halInstalledInRom: false, installedInRom: false,
  fullRomNamespaceValidated: false, vintfCompatibilityValidated: false,
  selinuxPolicyValidated: false, readyToPackage: false, readyToInstall: false,
  readyToFlash: false, deviceBootTested: false, bootValidated: false,
  phonePartitionsWritten: false, phoneDriversOpened: false, phoneSelinuxChanged: false,
});
export const historicalNeverallow = Object.freeze({ total: 5350, failedChecks: 16, conflictingAllows: 8, resolvedByThisTask: false });

export async function fetchPinned(url, { fetcher = fetch, wait = delay } = {}) {
  let error;
  for (let attempt = 0; attempt < 4; ++attempt) {
    try {
      const response = await fetcher(url, { signal: AbortSignal.timeout(25000) });
      if (response.ok) {
        const chunks = []; let bytes = 0;
        for await (const chunk of response.body) {
          bytes += chunk.byteLength;
          if (bytes > 4 * 1024 * 1024) throw new Error('Pinned small-source response exceeds its byte limit');
          chunks.push(chunk);
        }
        return Buffer.concat(chunks).toString('utf8');
      }
      const retry = [429, 500, 502, 503, 504].includes(response.status);
      const seconds = /^\d+$/.test(response.headers.get('retry-after') ?? '') ? Math.min(8, Number(response.headers.get('retry-after'))) : attempt + 1;
      await response.body?.cancel();
      error = new Error(`Pinned source request HTTP ${response.status}: ${url}`);
      if (!retry) throw Object.assign(error, { permanent: true });
      if (attempt !== 3) await wait(seconds * 1000);
    } catch (failure) {
      error = failure;
      if (failure.permanent || failure.message?.includes('byte limit')) throw failure;
      if (attempt !== 3) await wait((attempt + 1) * 1000);
    }
  }
  throw error;
}
// Pure read-only source verifier is safe to invoke locally for small reports.
// Native/cross-build entry points have the stricter hosted runner guard.
export async function verifySourcePins(options) {
  const revisions = [], files = [];
  for (const [name, pin] of Object.entries(pins)) {
    const metadata = JSON.parse((await fetchPinned(`https://android.googlesource.com/${pin.repository}/+/${pin.revision}?format=JSON`, options)).replace(/^\)\]\}'\s*/, ''));
    if (metadata.commit !== pin.revision || metadata.tree !== pin.tree) throw new Error(`Source revision/tree mismatch: ${name}`);
    revisions.push({ name, repository: pin.repository, revision: pin.revision, tree: pin.tree });
  }
  for (const [pinName, member, expected] of sourceFiles) {
    const pin = pins[pinName];
    const response = await fetchPinned(`https://android.googlesource.com/${pin.repository}/+/${pin.revision}/${member}?format=TEXT`, options);
    if (!/^[A-Za-z0-9+/=\r\n]+$/.test(response)) throw new Error(`Source response is not Gitiles base64: ${member}`);
    const bytes = Buffer.from(response, 'base64');
    if (digest(bytes) !== expected) throw new Error(`Source SHA-256 mismatch: ${member}`);
    files.push({ repository: pin.repository, revision: pin.revision, member, sha256: expected, bytes: bytes.length });
  }
  return { revisions, files, sourceBytes: files.reduce((total, entry) => total + entry.bytes, 0) };
}
export function overallStatus(report) {
  if (report.prerequisiteBlocked) return 'blocked-workflow-prerequisite';
  if (report.inputIntegrity?.passed !== true || report.inputIntegrity?.checked !== true) return 'failed-input-integrity';
  if (report.error) return 'blocked-diagnostic-error';
  if (!report.sourcesVerified) return 'blocked-source-verification';
  if (!report.hostCoreControlsPassed) return 'blocked-host-controls';
  if (!report.crossBuildPassed) return 'blocked-native-build-or-provider-audit';
  return 'offline-diagnostics-passed-no-service-execution';
}
function inputSnapshot(root, manifest) {
  return { root, manifestSha256: digest(fs.readFileSync(path.join(root, 'manifest.json'))),
    files: manifest.files.map(({ path, sha256, bytes }) => ({ path, sha256, bytes })) };
}
async function snapshotInputs() {
  const results = [snapshotProjectIntegrity()];
  for (const [root, verifier] of [[runtimeRoot, verifiedRuntimeInputs], [vintfRoot, verifiedVintfInputs]]) {
    const exists = fs.existsSync(path.join(root, 'manifest.json'));
    if (!exists) results.push({ root, present: false });
    else results.push({ present: true, ...inputSnapshot(root, await verifier()) });
  }
  return results;
}
export function boundedResult(report, build) {
  return { ...report, crossBuild: build ? {
    profile: build.profile, androidCompiledBothAbis: build.androidCompiledBothAbis,
    generatedAidlCompiledBothAbis: build.generatedAidlCompiledBothAbis, linkedBothAbis: build.linkedBothAbis,
    staticAuditsPassedBothAbis: build.staticAuditsPassedBothAbis, stockProviderAuditPassed: build.stockProviderAuditPassed,
    error: build.error?.slice(-4096) ?? null,
    abis: build.results.map(item => ({ arch: item.arch, passed: item.passed, androidCompiled: item.androidCompiled ?? false,
      generatedCompiled: item.generatedCompiled ?? false, linked: item.linked,
      api29RejectionPassed: item.api29Controls?.length === 2 && item.api29Controls.every(control => control.expectedRejection),
      finalClosurePassed: item.finalClosure?.passed ?? false, privateLoaderPassed: item.privateLoaderAudit?.passed ?? false,
      allStaticImportsPassed: item.staticGroupClosure?.passed ?? false,
      binarySymbolMetadataPassed: item.finalClosure?.strictMetadata?.passed ?? false,
      generatedBinaryMetadataPassed: item.generatedMetadataAudit?.strictMetadata?.passed ?? false,
      staticDefinitionMetadataPassed: item.strictStaticExplanations?.passed ?? false,
      unobservableObligations: item.finalClosure?.strictMetadata?.unobservableObligations?.slice(0, 24) ?? [],
      binaryMetadataGapCounts: {
        final: item.finalClosure?.strictMetadata?.symbolGaps?.length ?? null,
        staticGroup: item.staticGroupClosure?.strictMetadata?.symbolGaps?.length ?? null,
        generatedObjects: item.generatedMetadataAudit?.strictMetadata?.symbolGaps?.length ?? null,
      },
      unobservableStaticKindCount: item.staticGroupClosure?.strictMetadata?.unobservableObligations?.filter(entry => entry.applicable).length ?? null,
      unobservableGeneratedKindCount: item.generatedMetadataAudit?.strictMetadata?.unobservableObligations?.filter(entry => entry.applicable).length ?? null,
      qBionicObjectTransitivePassed: item.qBionicObjectAndTransitiveAudit?.passed ?? false,
      qBionicFinalStaticPassed: item.qBionicFinalAndStaticAudit?.passed ?? false, baselinePassed: item.baselinePassed ?? false,
      executableSha256: item.executable?.sha256 ?? null, executableBytes: item.executable?.bytes ?? null,
      missing: item.missing?.slice(0, 24) ?? [],
      units: item.units.map(unit => ({ name: unit.name, passed: unit.passed, log: unit.log, logSha256: unit.logSha256 })),
    })),
    stockVendor: build.stockVendor ? { status: build.stockVendor.status, passed: build.stockVendor.passed,
      sourceUnchanged: build.stockVendor.sourceUnchanged, input: build.stockVendor.input,
      error: build.stockVendor.error?.slice(-4096) ?? null,
      roots: build.stockVendor.roots?.map(elf => ({ source: elf.source, sha256: elf.sha256, abi: elf.abi })) ?? [],
      missingCount: build.stockVendor.closure?.missingDependencies.length ?? null,
      binaryMetadataPassed: build.stockVendor.closure?.strictMetadata?.passed ?? false,
      binaryMetadataGapCount: build.stockVendor.closure?.strictMetadata?.symbolGaps?.length ?? null,
      unobservableKindCount: build.stockVendor.closure?.strictMetadata?.unobservableObligations?.filter(entry => entry.applicable).length ?? null,
      strongWeakGapCount: build.stockVendor.closure?.symbolGaps.length ?? null } : null,
  } : null };
}
export function newReport() {
  return { schema: 1, task: 'Q HIDL1.0-1.3 to R stable AIDL V1 vibrator offline diagnostic',
    status: 'started', sourcesVerified: false, hostCoreControlsPassed: false, crossBuildPassed: false,
    historicalNeverallow, evaluatedHelperImportClosure: helperImportClosureEvidence,
    inputIntegrity: { passed: false, checked: false }, diagnostics: [], ...closedGates };
}
function recordFailure(report, phase, error) {
  const text = String(error?.stack ?? error).slice(-4096);
  report.error ??= `${phase}: ${text}`;
  report.diagnostics ??= [];
  if (report.diagnostics.length < 64) report.diagnostics.push({ phase, error: text });
  for (const cleanup of error?.outputCleanupErrors?.slice(0, 4) ?? [])
    if (report.diagnostics.length < 64) report.diagnostics.push({ phase: `${phase}:temporary-cleanup`, error: cleanup.slice(-1024) });
  report.status = overallStatus(report);
}
const filenames = ['hal-vibrator-adapter.json', 'summary.md'];
// A filename is not proof of ownership. Only an ordinary single-link inode
// created by this live writer may be replaced or removed. Observing a file never
// adopts it. The optional syscall boundary is used only by small JS fixtures.
export function createOutputIo(directory, { filesystem = fs } = {}) {
  const fs = filesystem;
  if (!path.isAbsolute(directory) || fs.realpathSync(directory) !== directory || !fs.lstatSync(directory).isDirectory())
    throw new Error('Canonical small-report directory required');
  let sequence = 0;
  const owned = new Map();
  const identity = (actual, kind) => ({ kind, dev: actual.dev.toString(), ino: actual.ino.toString(), mode: actual.mode.toString(),
    nlink: actual.nlink.toString(), uid: actual.uid.toString(),
    // Some filesystems synthesize directory birthtime from changing ctime.
    // Directory identity uses stable device/inode/mode/link/owner fields.
    ...(kind === 'regular' ? { birthtimeNs: actual.birthtimeNs?.toString() ?? null,
      ctimeNs: actual.ctimeNs?.toString() ?? null, mtimeNs: actual.mtimeNs?.toString() ?? null } : {}) });
  const directoryIdentity = Object.freeze({ ...identity(fs.lstatSync(directory, { bigint: true }), 'directory'), canonicalPath: directory });
  const same = (left, right) => JSON.stringify(left) === JSON.stringify(right);
  const target = name => {
    if (!filenames.includes(name)) throw new Error('Unowned report filename');
    if (fs.realpathSync(directory) !== directory || !fs.lstatSync(directory).isDirectory()
        || !same({ ...identity(fs.lstatSync(directory, { bigint: true }), 'directory'), canonicalPath: directory }, directoryIdentity)) throw new Error('Report parent identity changed');
    return path.join(directory, name);
  };
  const stat = filename => { try { return fs.lstatSync(filename, { bigint: true }); } catch (error) { if (error.code === 'ENOENT') return null; throw error; } };
  const requireOwnedOrAbsent = name => {
    const filename = target(name), actual = stat(filename), receipt = owned.get(name);
    if (!actual) return { filename, actual: null };
    if (!actual.isFile() || actual.isSymbolicLink() || actual.nlink !== 1n || !receipt
        || !same(receipt.directoryIdentity, directoryIdentity) || !same(identity(actual, 'regular'), receipt.identity))
      throw new Error(`Foreign or substituted output preserved; no owned ordinary identity permits removal/replacement: ${name}`);
    return { filename, actual, receipt };
  };
  const observe = name => {
    const filename = target(name), descriptor = fs.openSync(filename, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
    try {
      const actual = fs.fstatSync(descriptor, { bigint: true });
      if (!actual.isFile() || actual.nlink !== 1n || actual.size > 256n * 1024n) throw new Error('Unsafe or oversized persisted report');
      const captured = identity(actual, 'regular'), text = fs.readFileSync(descriptor, 'utf8');
      const persisted = fs.lstatSync(target(name), { bigint: true });
      if (!persisted.isFile() || !same(identity(persisted, 'regular'), captured)
          || !same(identity(fs.fstatSync(descriptor, { bigint: true }), 'regular'), captured)
          || Buffer.byteLength(text) > 256 * 1024) throw new Error('Persisted report identity changed during no-follow read');
      return { text, digest: digest(text), identity: captured, directoryIdentity: { ...directoryIdentity } };
    } finally { fs.closeSync(descriptor); }
  };
  return {
    directoryIdentity,
    observe,
    ownedProof(name) {
      target(name);
      const receipt = owned.get(name);
      return receipt ? structuredClone(receipt) : null;
    },
    write(name, text) {
      if (typeof text !== 'string' || Buffer.byteLength(text) > (name === 'summary.md' ? 16384 : 256 * 1024))
        throw new Error('Bounded ordinary report write exceeds its limit before any output effect');
      const { filename } = requireOwnedOrAbsent(name);
      const temporary = path.join(directory, `.vibrator-output-${process.pid}-${sequence++}.tmp`);
      let descriptor, created = false, temporaryIdentity, firstError;
      try {
        descriptor = fs.openSync(temporary, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600);
        created = true;
        temporaryIdentity = identity(fs.fstatSync(descriptor, { bigint: true }), 'regular');
        fs.writeFileSync(descriptor, text);
        temporaryIdentity = identity(fs.fstatSync(descriptor, { bigint: true }), 'regular');
        target(name);
        const temporaryStat = fs.lstatSync(temporary, { bigint: true });
        if (!temporaryStat.isFile() || temporaryStat.nlink !== 1n || !same(identity(temporaryStat, 'regular'), temporaryIdentity))
          throw new Error('Temporary output identity substituted before commit');
        // Check the retained committed identity immediately before replacement.
        // A foreign single-link ordinary file is no more owned than a symlink.
        requireOwnedOrAbsent(name);
        fs.renameSync(temporary, filename);
        const committed = fs.fstatSync(descriptor, { bigint: true });
        const stable = item => [item.dev, item.ino, item.mode, item.nlink, item.uid].map(String).join(':');
        if (!committed.isFile() || committed.nlink !== 1n || stable(committed) !== stable(temporaryStat))
          throw new Error('Committed output is no longer the exclusive ordinary temporary inode');
        // This receipt is derived from the owned descriptor, not from whatever
        // may have appeared at the destination during a later boundary.
        owned.set(name, { identity: identity(committed, 'regular'), directoryIdentity: { ...directoryIdentity } });
        const finalPath = stat(target(name));
        if (!finalPath?.isFile() || !same(identity(finalPath, 'regular'), owned.get(name).identity))
          throw new Error('Foreign output substituted during commit; original ownership retained without adoption');
        fs.closeSync(descriptor); descriptor = undefined;
      } catch (error) { firstError = error; }
      finally {
        const cleanupError = error => {
          if (!firstError) firstError = error;
          else { firstError.outputCleanupErrors ??= []; firstError.outputCleanupErrors.push(String(error.message)); }
        };
        if (descriptor !== undefined) {
          try { temporaryIdentity = identity(fs.fstatSync(descriptor, { bigint: true }), 'regular'); }
          catch (error) { cleanupError(error); }
          try { fs.closeSync(descriptor); } catch (error) { cleanupError(error); }
        }
        try {
          const leftover = created ? stat(temporary) : null;
          if (leftover) {
            target(name);
            if (!leftover.isFile() || leftover.nlink !== 1n || !same(identity(leftover, 'regular'), temporaryIdentity)) throw new Error('Unowned substituted temporary output retained without following links');
            const latest = stat(temporary);
            if (!latest?.isFile() || latest.nlink !== 1n || !same(identity(latest, 'regular'), temporaryIdentity)) throw new Error('Temporary output identity changed before owned cleanup');
            fs.unlinkSync(temporary);
          }
        } catch (error) { cleanupError(error); }
      }
      if (firstError) throw firstError;
    },
    read(name) { return observe(name).text; },
    remove(name) {
      const { filename, actual } = requireOwnedOrAbsent(name);
      if (!actual) { owned.delete(name); return { removed: false }; }
      requireOwnedOrAbsent(name);
      fs.unlinkSync(filename);
      owned.delete(name);
      return { removed: true, kind: 'owned-ordinary-single-link', identity: identity(actual, 'regular') };
    },
    log(text) { console.error(text); },
  };
}
function summaryOf(report, pairId) {
  return `# Vibrator offline diagnostic\n\nResult: ${report.status}\nEvidence pair: ${pairId}\n\nPinned source verification: ${report.sourcesVerified}; host production-core controls: ${report.hostCoreControlsPassed}; both-ABI/native/provider audits: ${report.crossBuildPassed}; unchanged input finalizer: ${report.inputIntegrity.passed}.\n\nFirst error: ${report.error ?? 'none'}\n\nNo Android service, Binder driver, guest manager, hardware or ROM init was executed. Historical neverallow 5350/16/8 remains unresolved. ROM/package/install/flash/boot gates remain false. Full native evidence is a separate GitHub-only artifact.\n`;
}
function safeDiagnostic(io, report, message) {
  try { io.log(message); return true; } catch (error) { recordFailure(report, 'diagnostic-output', error); return false; }
}
function purgeOwnedOutputs(io, report, phase) {
  for (const name of filenames) {
    try {
      const removal = io.remove(name);
      if (removal?.removed) {
        report.staleOutputRemovals ??= [];
        if (report.staleOutputRemovals.length < 24) report.staleOutputRemovals.push({ phase, name, ...removal });
      }
    } catch (error) { recordFailure(report, `${phase}:${name}`, error); }
  }
}
// All output attempts are bounded. Both files get an independent attempt even
// if the other fails. Any failure is sticky, including write-then-throw and
// readback failure. Retries render a blocked result, never a recovered success.
function observeExpected(io, name, text, previous) {
  const observed = io.observe(name);
  const ownership = io.ownedProof(name);
  if (observed.text !== text || observed.digest !== digest(text) || observed.identity?.kind !== 'regular' || observed.identity.nlink !== '1'
      || observed.directoryIdentity?.kind !== 'directory' || JSON.stringify(observed.directoryIdentity) !== JSON.stringify(io.directoryIdentity)
      || !ownership || JSON.stringify(observed.identity) !== JSON.stringify(ownership.identity)
      || JSON.stringify(observed.directoryIdentity) !== JSON.stringify(ownership.directoryIdentity)
      || previous && (JSON.stringify(observed.identity) !== JSON.stringify(previous.identity)
        || JSON.stringify(observed.directoryIdentity) !== JSON.stringify(previous.directoryIdentity)))
    throw new Error(`Complete output pair lost exact bytes/no-follow identity: ${name}`);
  return structuredClone(observed);
}
function verifyOutputPair(io, proof) {
  for (const name of proof.order) observeExpected(io, name, proof.observed[name].text, proof.observed[name]);
}
export function finalizeOutputs(report, build, io, { pairId = digest(`${report.task}\n${report.inputIntegrity?.beforeSha256 ?? ''}\n${report.error ?? ''}`), maxAttempts = 3,
  firstOutput = 'hal-vibrator-adapter.json' } = {}) {
  if (!Number.isInteger(maxAttempts) || maxAttempts < 1 || maxAttempts > 3) throw new Error('Output retry bound must be 1..3');
  if (!filenames.includes(firstOutput)) throw new Error('Invalid first owned output');
  for (let attempt = 1; attempt <= maxAttempts; ++attempt) {
    const order = attempt % 2 ? [firstOutput, filenames.find(name => name !== firstOutput)] : [filenames.find(name => name !== firstOutput), firstOutput];
    report.status = overallStatus(report);
    let texts;
    try {
      const summary = summaryOf(report, pairId);
      report.outputFinalization = { version: 2, complete: true, pairId, attempt, summarySha256: digest(summary), directoryIdentity: io.directoryIdentity, writeOrder: order };
      const json = `${JSON.stringify(boundedResult(report, build), null, 2)}\n`;
      if (Buffer.byteLength(json) > 256 * 1024 || Buffer.byteLength(summary) > 16384) throw new Error('Bounded report output size exceeded');
      texts = { 'hal-vibrator-adapter.json': json, 'summary.md': summary };
    } catch (error) {
      recordFailure(report, 'render-bounded-outputs', error);
      // A report too large to render cannot prevent a separate blocked summary
      // or a minimal bounded JSON from being attempted.
      const summary = summaryOf(report, pairId);
      report.outputFinalization = { version: 2, complete: true, pairId, attempt, summarySha256: digest(summary), directoryIdentity: io.directoryIdentity, writeOrder: order };
      const minimal = { ...newReport(), status: report.status, error: report.error, prerequisiteBlocked: report.prerequisiteBlocked,
        inputIntegrity: report.inputIntegrity, diagnostics: report.diagnostics.slice(-8), outputFinalization: report.outputFinalization,
        fullBoundedProjectionUnavailable: true };
      texts = { 'hal-vibrator-adapter.json': `${JSON.stringify(minimal, null, 2)}\n`, 'summary.md': summary };
    }
    let failed = !texts;
    const proof = { order, observed: {} };
    if (texts) for (const name of order) {
      try {
        io.write(name, texts[name]);
        proof.observed[name] = observeExpected(io, name, texts[name]);
      } catch (error) { failed = true; recordFailure(report, `persist:${name}:attempt-${attempt}`, error); }
    }
    if (!failed) {
      try { verifyOutputPair(io, proof); }
      catch (error) { failed = true; recordFailure(report, `verify-complete-pair:attempt-${attempt}`, error); }
    }
    if (!failed) return { complete: true, report, status: report.status, proof };
    report.outputFinalization = { version: 2, complete: false, pairId, attempt };
    purgeOwnedOutputs(io, report, `remove-unconfirmed-output:attempt-${attempt}`);
  }
  report.status = overallStatus(report);
  report.outputFinalization = { ...report.outputFinalization, complete: false, exhausted: true };
  const remaining = [];
  for (const name of filenames) {
    try { io.read(name); remaining.push({ name, unconfirmedStaleOutputMayRemain: true }); }
    catch (error) { if (error.code !== 'ENOENT') remaining.push({ name, unreadableOrUnsafeOutputMayRemain: true, error: String(error.message).slice(-512) }); }
  }
  report.outputFinalization.remaining = remaining;
  safeDiagnostic(io, report, JSON.stringify({ status: report.status, error: report.error, outputFinalization: report.outputFinalization, diagnostics: report.diagnostics }));
  return { complete: false, report, status: report.status };
}

export function readCompletedPair(io) {
  const observed = Object.fromEntries(filenames.map(name => [name, io.observe(name)]));
  const json = observed['hal-vibrator-adapter.json'].text, summary = observed['summary.md'].text;
  const report = JSON.parse(json), pair = report.outputFinalization;
  if (report.schema !== 1 || !pair || pair.version !== 2 || pair.complete !== true || !/^[a-f0-9]{64}$/.test(pair.pairId ?? '')
      || JSON.stringify(pair.directoryIdentity) !== JSON.stringify(io.directoryIdentity)
      || digest(summary) !== pair.summarySha256 || !summary.includes(`Evidence pair: ${pair.pairId}\n`)
      || !summary.includes(`Result: ${report.status}\n`) || Object.keys(closedGates).some(key => report[key] !== false)
      || report.status !== overallStatus(report)) throw new Error('No coherent complete closed-gate report/summary pair');
  // A new process may verify an existing coherent pair for read-only use. It
  // cannot adopt its inodes for cleanup or replacement from file contents.
  for (const name of filenames) {
    const again = io.observe(name);
    if (again.text !== observed[name].text || again.digest !== observed[name].digest
        || JSON.stringify(again.identity) !== JSON.stringify(observed[name].identity)
        || JSON.stringify(again.directoryIdentity) !== JSON.stringify(observed[name].directoryIdentity))
      throw new Error('Read-only complete report pair changed during validation');
  }
  return report;
}

// The real hosted run and pure-JS failure fixtures use this same orchestration.
// Injected boundaries never fall through to compilers, native inputs or drivers.
export async function orchestrateDiagnostic(boundary) {
  const report = newReport();
  let before, build;
  purgeOwnedOutputs(boundary.io, report, 'remove-previous-owned-output');
  try {
    before = await boundary.captureInputs();
    report.sourceVerification = await boundary.verifySources();
    report.sourcesVerified = true;
    await boundary.hostControls(report);
    report.hostCoreControlsPassed = true;
    report.hostBoundary = 'Same production C++ core and synchronous callback template; stateful in-process backend, no Android/Binder/manager/service/driver emulation';
    build = await boundary.build();
    report.crossBuildPassed = build.passed;
  } catch (error) { recordFailure(report, 'diagnostic-work', error); }
  finally {
    try { await boundary.cleanup(); } catch (error) { recordFailure(report, 'cleanup-host-controls', error); }
    // Input hashing is independent of cleanup and of evidence/output storage.
    let after;
    try {
      after = await boundary.captureInputs();
      report.inputIntegrity = { checked: true, passed: !!before && JSON.stringify(after) === JSON.stringify(before),
        beforeSha256: before ? digest(JSON.stringify(before)) : null, afterSha256: digest(JSON.stringify(after)) };
    } catch (error) {
      report.inputIntegrity = { checked: true, passed: false, error: String(error.message).slice(-4096) };
      recordFailure(report, 'input-integrity-recheck', error);
    }
    // Preserve the captured baseline and the failure even if rehashing itself
    // failed; a helper mismatch must not erase its before/after ledger.
    try { await boundary.persistIntegrity({ before: before ?? null, after: after ?? null, ...report.inputIntegrity }); }
    catch (error) { recordFailure(report, 'persist-full-integrity-evidence', error); }
    try { report.fullEvidence = await boundary.fullEvidence(); }
    catch (error) { recordFailure(report, 'full-evidence-hash', error); }
  }
  const result = finalizeOutputs(report, build, boundary.io, boundary.outputOptions);
  if (result.complete) {
    let failed = !safeDiagnostic(boundary.io, report, summaryOf(report, report.outputFinalization.pairId));
    try { verifyOutputPair(boundary.io, result.proof); }
    catch (error) { failed = true; recordFailure(report, 'verify-pair-after-last-controlled-boundary', error); }
    if (failed) {
      purgeOwnedOutputs(boundary.io, report, 'remove-unconfirmed-final-boundary-output');
      return finalizeOutputs(report, build, boundary.io, boundary.outputOptions);
    }
  }
  return result;
}

export function finalizePrerequisite(io, priorJobStatus = 'unknown') {
  let existing, validationError;
  try { existing = readCompletedPair(io); } catch (error) { validationError = error; }
  if (existing && (existing.status !== 'offline-diagnostics-passed-no-service-execution' || priorJobStatus === 'success'))
    return { complete: true, keptVerifiedPair: true, report: existing, status: existing.status };
  const report = newReport(); report.prerequisiteBlocked = true;
  recordFailure(report, 'workflow-prerequisite', validationError ?? new Error(`Prior workflow status does not confirm successful completion: ${priorJobStatus}`));
  purgeOwnedOutputs(io, report, 'remove-unconfirmed-prerequisite-output');
  return finalizeOutputs(report, null, io);
}

async function nativeHostControls(report, evidence, binary, retainOwnership) {
    assertRealRunner();
    try { fs.lstatSync(binary); throw new Error('Existing host-control output is not owned by this compilation; preserving it'); }
    catch (error) { if (error.code !== 'ENOENT') throw error; }
    const sourceArgs = ['-std=c++17', '-pthread', '-Wall', '-Wextra', '-Werror', '-pedantic', '-fsanitize=address,undefined', '-fno-omit-frame-pointer',
      path.join(project, 'compat/hal-vibrator-adapter/core.cpp'), path.join(project, 'tests/hal-vibrator-adapter.cpp'), '-o', binary];
    report.hostControls = { compiler: 'g++', args: sourceArgs, sources: ['compat/hal-vibrator-adapter/core.h',
      'compat/hal-vibrator-adapter/core.cpp', 'tests/hal-vibrator-adapter.cpp'].map(member => ({ member,
        sha256: digest(fs.readFileSync(path.join(project, member))) })) };
    const compiled = spawnSync('g++', sourceArgs, { encoding: 'utf8', timeout: 120000, maxBuffer: 1024 * 1024 });
    const log = `${compiled.stdout ?? ''}${compiled.stderr ?? ''}${compiled.error?.message ?? ''}`;
    report.hostControls.compilation = { exit: compiled.status, signal: compiled.signal,
      error: compiled.error?.message ?? null, logSha256: digest(log) };
    fs.writeFileSync(path.join(evidence, 'host-compile.txt'), log);
    if (compiled.status !== 0 || compiled.error || compiled.signal) throw new Error('Production core host controls failed to compile; inspect full evidence');
    const parent = fs.lstatSync(evidence, { bigint: true });
    const descriptor = fs.openSync(binary, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
    try {
      const actual = fs.fstatSync(descriptor, { bigint: true });
      if (!actual.isFile() || actual.nlink !== 1n || fs.realpathSync(evidence) !== evidence || !parent.isDirectory() || parent.isSymbolicLink())
        throw new Error('Host-control compiler output lacks ordinary single-link ownership evidence');
      retainOwnership({ parent: [parent.dev, parent.ino, parent.mode, parent.uid].map(String).join(':'),
        file: [actual.dev, actual.ino, actual.mode, actual.uid, actual.nlink, actual.ctimeNs, actual.mtimeNs].map(String).join(':') });
    } finally { fs.closeSync(descriptor); }
    const control = spawnSync(binary, [], { encoding: 'utf8', timeout: 20000, maxBuffer: 1024 * 1024,
      env: { ...process.env, ASAN_OPTIONS: 'detect_leaks=1:abort_on_error=1', UBSAN_OPTIONS: 'halt_on_error=1' } });
    fs.writeFileSync(path.join(evidence, 'host-controls.txt'), `${control.stdout ?? ''}${control.stderr ?? ''}${control.error?.message ?? ''}`);
    report.hostControls.execution = { exit: control.status, signal: control.signal, error: control.error?.message ?? null,
      binarySha256: digest(fs.readFileSync(binary)) };
    if (control.status !== 0 || control.error || control.signal) throw new Error('Production core host controls failed; inspect full evidence');
}
export async function run() {
  assertRealRunner();
  const reports = prepareOutput('hal-vibrator-adapter-reports');
  const evidence = prepareOutput('hal-vibrator-adapter-full-evidence');
  const binary = path.join(evidence, 'host-vibrator-controls');
  let hostControlOwnership;
  const result = await orchestrateDiagnostic({ io: createOutputIo(reports), captureInputs: snapshotInputs, verifySources: verifySourcePins,
    hostControls: report => nativeHostControls(report, evidence, binary, receipt => { hostControlOwnership = receipt; }), build: () => crossBuild({ evidence }),
    cleanup() {
      try {
        const actual = fs.lstatSync(binary, { bigint: true }), parent = fs.lstatSync(evidence, { bigint: true });
        if (!hostControlOwnership || !actual.isFile() || actual.isSymbolicLink() || actual.nlink !== 1n || !parent.isDirectory() || parent.isSymbolicLink()
            || fs.realpathSync(evidence) !== evidence || [parent.dev, parent.ino, parent.mode, parent.uid].map(String).join(':') !== hostControlOwnership.parent
            || [actual.dev, actual.ino, actual.mode, actual.uid, actual.nlink, actual.ctimeNs, actual.mtimeNs].map(String).join(':') !== hostControlOwnership.file)
          throw new Error('Foreign host-control output preserved; exact owned ordinary compiler-output identity required for cleanup');
        const latest = fs.lstatSync(binary, { bigint: true });
        if ([latest.dev, latest.ino, latest.mode, latest.uid, latest.nlink, latest.ctimeNs, latest.mtimeNs].map(String).join(':') !== hostControlOwnership.file)
          throw new Error('Host-control ownership changed immediately before cleanup; preserving substitute');
        fs.unlinkSync(binary);
      } catch (error) { if (error.code !== 'ENOENT') throw error; }
    },
    persistIntegrity(value) { fs.writeFileSync(path.join(evidence, 'source-integrity.full.json'), `${JSON.stringify(value, null, 2)}\n`, { flag: 'wx' }); },
    fullEvidence() {
      const fullFilename = path.join(evidence, 'vibrator-cross-build.full.json');
      let buildReportSha256 = null;
      try {
        const descriptor = fs.openSync(fullFilename, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
        try { if (!fs.fstatSync(descriptor).isFile()) throw new Error('Unsafe full report'); buildReportSha256 = digest(fs.readFileSync(descriptor)); }
        finally { fs.closeSync(descriptor); }
      } catch (error) { if (error.code !== 'ENOENT') throw error; }
      return { uploadedSeparately: true, artifact: 'vayu-a10-hal-vibrator-adapter-full-evidence', buildReportSha256 };
    },
  });
  if (!result.complete || result.status !== 'offline-diagnostics-passed-no-service-execution') process.exitCode = 1;
  return result;
}
export function writePrerequisiteReport() {
  assertRealRunner();
  const reports = prepareOutput('hal-vibrator-adapter-reports');
  const result = finalizePrerequisite(createOutputIo(reports), process.env.HAL_VIBRATOR_PRIOR_JOB_STATUS);
  if (!result.complete) process.exitCode = 1;
  return result;
}
if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  if (process.argv[2] === '--guard') assertRealRunner();
  else if (process.argv[2] === '--finalize-prerequisite') writePrerequisiteReport();
  else if (process.argv[2] === '--print-summary') {
    assertRealRunner();
    const io = createOutputIo(prepareOutput('hal-vibrator-adapter-reports'));
    readCompletedPair(io); console.log(io.read('summary.md'));
  }
  else if (!process.argv[2]) await run();
  else throw new Error('Unknown vibrator diagnostic option');
}
