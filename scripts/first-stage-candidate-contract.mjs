import * as fs from 'node:fs';
import * as path from 'node:path';
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { gunzipSync } from 'node:zlib';
import { fileURLToPath } from 'node:url';
import { splitBootV2 } from './build-boot-candidate.mjs';
import { unencryptedFstab } from './experimental-profile.mjs';
import { parseFstab } from './boot-path-audit.mjs';
import { DT_PINS, DT_CLOSED_GATES, DtAuditInputs, exclusiveWrite,
  requireDtRunner, validateDtProject } from './first-stage-dt-audit.mjs';

const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const prefix = 'first-stage-candidate-contract';
const owned = path.join(project, 'compat', prefix);
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const align4 = n => Math.ceil(n / 4) * 4;
const MiB = 1024 ** 2;
export const CANDIDATE_PINS = Object.freeze(JSON.parse(fs.readFileSync(path.join(owned, 'pins.json'))));
export const CANDIDATE_LIMITS = Object.freeze({ cpioBytes: 16 * MiB, gzipBytes: 4 * MiB,
  entries: 512, nameBytes: 4096, fstabBytes: 256 * 1024, reportBytes: 512 * 1024,
  sourceBytes: MiB, responseBytes: 2 * MiB, evidenceBytes: 8 * MiB });
export const CANDIDATE_REPOSITORY_INPUTS = Object.freeze(['roms.json', 'port-plan.json',
  `compat/${prefix}/pins.json`, `scripts/${prefix}.mjs`, `.github/workflows/${prefix}.yml`,
  'scripts/first-stage-dt-audit.mjs', 'compat/first-stage-dt-audit/pins.json',
  'scripts/build-boot-candidate.mjs', 'scripts/experimental-profile.mjs', 'scripts/layout-audit.mjs',
  'scripts/boot-path-audit.mjs', 'scripts/cache.mjs', 'scripts/native-audit.mjs', 'scripts/stream-ota.mjs']);
export const CANDIDATE_REQUIRED_INPUTS = Object.freeze([
  { path: `.rom-cache/roms/${DT_PINS.base.md5}.zip`, group: 'archive', maximum: 8 * 1024 ** 3 },
  ...[['manifest', 'profile-manifest.json', CANDIDATE_LIMITS.reportBytes],
    ['gzip', 'ramdisk-no-encryption.cpio.gz', CANDIDATE_LIMITS.gzipBytes],
    ['cmdline', 'boot-cmdline.txt', 2048]].map(([key, file, maximum]) => ({
    path: `${prefix}-input/profile/candidate/${file}`, group: 'candidate', key, maximum })),
  ...CANDIDATE_REPOSITORY_INPUTS.map(file => ({ path: file, group: 'loaded', key: file, maximum: CANDIDATE_LIMITS.sourceBytes })),
  ...CANDIDATE_PINS.reports.map(pin => ({ path: `${prefix}-input/${pin.id}/${pin.file}`,
    group: 'blobs', key: pin.id, maximum: CANDIDATE_LIMITS.reportBytes })),
].map(Object.freeze));
export const CANDIDATE_CLOSED_GATES = Object.freeze({ ...DT_CLOSED_GATES,
  candidateContractSatisfied: false, candidateReadyForHandoff: false, directoryCorrectionSelected: false,
  candidateFstabParsedNatively: false, currentDataDecrypted: false });
export const CPIO_FIELDS = Object.freeze(['ino', 'mode', 'uid', 'gid', 'nlink', 'mtime', 'filesize',
  'devmajor', 'devminor', 'rdevmajor', 'rdevminor', 'namesize', 'check']);
const requiredMounts = ['/system', '/system_ext', '/product', '/vendor', '/odm'];
const nativeControls = ['seccomp-blocked-openat', 'valid-ordinary-flags-and-order',
  'encryption-and-metadata-fields', 'missing-fs-manager-column', 'slot-selection-stub-rejects-boundary',
  'comment-only-no-entries', 'percent-zram-host-query-blocked'];

export function requireCandidateRunner(env = process.env, platform = process.platform,
  arch = process.arch, workspace = project) {
  requireDtRunner(env, platform, arch, workspace);
  if (workspace !== '/home/runner/work/vayu-miui-a10/vayu-miui-a10'
    || env.RUNNER_TEMP !== '/home/runner/work/_temp' || env.RUNNER_ARCH !== 'X64') {
    throw new Error('Fixed canonical hosted workspace and temporary root required');
  }
}

// Parse bytes only: never extract members, follow an Android symlink or create a device node.
export function inspectCandidateCpio(bytes) {
  if (!Buffer.isBuffer(bytes) || !bytes.length || bytes.length > CANDIDATE_LIMITS.cpioBytes) throw new Error('CPIO byte budget');
  const entries = [], names = new Set(); let offset = 0;
  while (offset + 110 <= bytes.length) {
    if (entries.length > CANDIDATE_LIMITS.entries) throw new Error('CPIO entry budget');
    const header = bytes.subarray(offset, offset + 110), text = header.toString('latin1');
    const magic = text.slice(0, 6);
    if (!['070701', '070702'].includes(magic) || !/^[a-fA-F0-9]{104}$/.test(text.slice(6))) throw new Error('Invalid newc header');
    const fields = CPIO_FIELDS.map((_, i) => Number.parseInt(text.slice(6 + 8 * i, 14 + 8 * i), 16));
    const size = fields[6], nameSize = fields[11];
    if (nameSize < 2 || nameSize > CANDIDATE_LIMITS.nameBytes || offset + 110 + nameSize > bytes.length) throw new Error('CPIO name bounds');
    const nameBytes = bytes.subarray(offset + 110, offset + 110 + nameSize);
    if (nameBytes.at(-1) !== 0 || nameBytes.subarray(0, -1).includes(0)) throw new Error('CPIO name terminator');
    const name = nameBytes.subarray(0, -1).toString('latin1');
    if (!/^[A-Za-z0-9_+./!-]+$/.test(name) || name.startsWith('/')
      || name.split('/').some(p => !p || p === '.' || p === '..') || names.has(name)) throw new Error('Ambiguous or unsafe CPIO name');
    names.add(name);
    const dataOffset = align4(offset + 110 + nameSize), end = align4(dataOffset + size);
    if (dataOffset > bytes.length || size > bytes.length - dataOffset || end > bytes.length) throw new Error('CPIO payload bounds');
    const data = bytes.subarray(dataOffset, dataOffset + size);
    const sum = data.reduce((total, byte) => (total + byte) >>> 0, 0);
    if ((magic === '070702' && sum !== fields[12]) || (magic === '070701' && fields[12] !== 0)) throw new Error('CPIO checksum differs');
    const entry = { name, magic, fields, headerAndName: bytes.subarray(offset, dataOffset),
      data, padding: bytes.subarray(dataOffset + size, end), record: bytes.subarray(offset, end) };
    if (name === 'TRAILER!!!') {
      if (size || bytes.subarray(end).some(b => b !== 0)) throw new Error('CPIO trailer/tail differs');
      return { entries, trailer: entry, tailBytes: bytes.length - end, sha256: sha(bytes), bytes: bytes.length };
    }
    if (entries.length === CANDIDATE_LIMITS.entries) throw new Error('CPIO entry budget');
    const type = fields[1] & 0xf000;
    if (![0x4000, 0x8000, 0xa000].includes(type) || (type === 0x4000 && size !== 0)) throw new Error('Unsupported CPIO member type');
    entries.push(entry); offset = end;
  }
  throw new Error('CPIO trailer missing');
}

export function compareCandidateCpio(stockBytes, candidateBytes) {
  const stock = inspectCandidateCpio(stockBytes), candidate = inspectCandidateCpio(candidateBytes);
  if (stock.entries.length !== candidate.entries.length) throw new Error('CPIO member count changed');
  if (!stock.trailer.record.equals(candidate.trailer.record)) throw new Error('CPIO trailer metadata changed');
  const changes = [], entries = [];
  for (let i = 0; i < stock.entries.length; i++) {
    const before = stock.entries[i], after = candidate.entries[i];
    if (before.name !== after.name || before.magic !== after.magic) throw new Error('CPIO order/name/format changed');
    const isFstab = /(?:^|\/)fstab[^/]*$/.test(before.name);
    const allowed = isFstab ? [6, 12] : [];
    for (let f = 0; f < CPIO_FIELDS.length; f++) {
      if (!allowed.includes(f) && before.fields[f] !== after.fields[f]) throw new Error(`CPIO metadata changed: ${before.name}:${CPIO_FIELDS[f]}`);
    }
    const normalized = Buffer.from(after.headerAndName);
    for (const f of allowed) before.headerAndName.copy(normalized, 6 + 8 * f, 6 + 8 * f, 14 + 8 * f);
    if (!before.headerAndName.equals(normalized)) throw new Error(`CPIO header/name bytes changed: ${before.name}`);
    if (isFstab) {
      if ((before.fields[1] & 0xf000) !== 0x8000 || before.fields[4] !== 1 || before.data.length > CANDIDATE_LIMITS.fstabBytes) {
        throw new Error('Independent bounded regular fstab required');
      }
      if (!Buffer.from(before.data.toString('utf8')).equals(before.data)) throw new Error('Non-UTF8 fstab');
      const expected = unencryptedFstab(before.data.toString('utf8'));
      if (!Buffer.from(expected.text).equals(after.data) || after.padding.some(b => b !== 0)) throw new Error('Candidate fstab contains an unreviewed change');
      changes.push({ name: before.name, sourceSha256: sha(before.data), sha256: sha(after.data),
        removedFlags: expected.changes, fileSizeChanged: before.fields[6] !== after.fields[6], checksumChanged: before.fields[12] !== after.fields[12] });
    } else if (!before.record.equals(after.record)) throw new Error(`Untouched CPIO record changed: ${before.name}`);
    entries.push({ name: before.name, sourceFields: Object.fromEntries(CPIO_FIELDS.map((k, n) => [k, before.fields[n]])),
      candidateFields: Object.fromEntries(CPIO_FIELDS.map((k, n) => [k, after.fields[n]])),
      sourceSha256: sha(before.data), sha256: sha(after.data), payloadBytes: after.data.length,
      immutableFieldsPreserved: true, untouchedRecordBytesPreserved: isFstab ? null : true });
  }
  if (!changes.length) throw new Error('No ramdisk fstab to compare');
  return { rawCpioCompared: true, memberMetadataPreserved: true, memberOrderPreserved: true,
    allUntouchedRecordsByteIdentical: true, trailerByteIdentical: true, sourceCpioSha256: stock.sha256,
    candidateCpioSha256: candidate.sha256, sourceTailBytes: stock.tailBytes, candidateTailBytes: candidate.tailBytes,
    archivePaddingMayDiffer: true, entries, changes };
}

export function authenticateCandidateReports(blobs) {
  const reports = {};
  for (const pin of CANDIDATE_PINS.reports) {
    const bytes = blobs[pin.id];
    if (!Buffer.isBuffer(bytes) || bytes.length !== pin.bytes || sha(bytes) !== pin.sha256) throw new Error(`Pinned candidate report differs: ${pin.id}`);
    const value = JSON.parse(bytes);
    if (value.run !== pin.run || value.readyToPackage !== false || value.deviceBootTested !== false) throw new Error(`Candidate report identity/gates differ: ${pin.id}`);
    reports[pin.id] = value;
  }
  return reports;
}

export function reviewCandidateReports(reports) {
  const { profile, boot, dt, fstabNative } = reports, expected = CANDIDATE_PINS.candidate;
  const ramdisk = boot.components?.filter(c => c.name === 'ramdisk');
  if (profile.ramdisk?.bytes !== expected.gzipBytes || profile.ramdisk.sha256 !== expected.gzipSha256
    || profile.ramdisk.sourceCpioSha256 !== expected.stockCpioSha256 || profile.ramdisk.candidateCpioSha256 !== expected.candidateCpioSha256
    || boot.profileRun !== profile.run || boot.boot?.sha256 !== expected.bootSha256
    || ramdisk?.length !== 1 || ramdisk[0].sha256 !== expected.gzipSha256 || ramdisk[0].bytes !== expected.gzipBytes
    || boot.sourceBootSha256 !== DT_PINS.payloads.boot.sha256 || boot.originalZipCacheUnchanged !== true
    || dt.ramdisk?.cpioSha256 !== expected.stockCpioSha256 || dt.allInputsUnchanged !== true
    || dt.dtInventoryCompleted !== true || dt.actualDtSelectionKnown !== false || dt.actualFstabSelectionKnown !== false) {
    throw new Error('Pinned profile/boot/DT cross-report binding differs');
  }
  for (const [role, pin] of [['base', DT_PINS.base], ['donor', DT_PINS.donor]]) {
    if (['device', 'android', 'version', 'md5'].some(k => profile.source?.[role]?.[k] !== pin[k])) throw new Error('Candidate ROM identity differs');
  }
  if (!Array.isArray(profile.ramdisk.entries) || !Array.isArray(dt.ramdisk.entries)
    || profile.ramdisk.entries.length !== dt.ramdisk.entries.length) throw new Error('Report CPIO member count differs');
  const names = new Set();
  for (const [i, entry] of profile.ramdisk.entries.entries()) {
    const before = dt.ramdisk.entries[i];
    if (names.has(entry.name) || entry.name !== before.name || entry.mode !== before.mode
      || !Array.isArray(entry.metadataFieldsPreserved) || entry.metadataFieldsPreserved.length !== 11
      || (entry.name !== 'fstab.qcom' && entry.sha256 !== before.sha256)) throw new Error('Report member identity differs');
    names.add(entry.name);
  }
  const fstab = profile.ramdisk.entries.find(e => e.name === 'fstab.qcom');
  if (fstab?.sha256 !== DT_PINS.payloads.candidateFstab.sha256) throw new Error('Candidate fstab report identity differs');
  if (fstabNative.status !== 'completed-native-pinned-aosp-parser-behavior-only'
    || fstabNative.sourceRevision !== CANDIDATE_PINS.revisions.r || fstabNative.nativeParserCompleted !== true
    || !Array.isArray(fstabNative.controls) || fstabNative.controls.length !== nativeControls.length
    || nativeControls.some(id => fstabNative.controls.filter(c => c.id === id && c.passed === true).length !== 1)
    || fstabNative.actualDtSelectionKnown !== false || fstabNative.actualFstabSelectionKnown !== false) {
    throw new Error('Synthetic native parser evidence differs');
  }
  const fstabReview = profile.fstabs?.find(f => f.scope === 'boot-ramdisk' && f.name === 'fstab.qcom')?.review;
  const profileLogical = fstabReview?.logicalMounts;
  if (!Array.isArray(profileLogical) || profileLogical.length !== 5
    || requiredMounts.some(p => profileLogical.filter(e => e.mountPoint === p).length !== 1 || !fstabReview.firstStageMounts?.includes(p))) {
    throw new Error('Five candidate logical first-stage entries required');
  }
  const scenarios = dt.trees.filter(t => /^boot-dtb-[0-9]+$/.test(t.id)).map(t => {
    const observation = t.defaultPathObservation;
    const points = observation.entries.map(e => e.mountPoint);
    const textAvailable = observation.outcome === 'source-dt-text-available-parser-not-executed';
    return { id: t.id, sha256: t.sha256, scope: 'Unmodified default-directory tree; acceptance and actual selection unknown',
      sourceTextOutcome: observation.outcome, mountPointsIfDtAccepted: textAvailable ? points : null,
      missingCandidateLogicalMountsIfDtAccepted: textAvailable ? requiredMounts.filter(p => !points.includes(p)) : null,
      nextBranchIfDtRejected: 'ReadDefaultFstab fallback; file visibility and bootloader overrides remain conditional',
      ramdiskEntriesAppendedIfDtAccepted: false, nativeParserExecutedForThisTree: false };
  });
  if (scenarios.length !== 5) throw new Error('Expected five bounded stock boot DTB scenarios');
  return { scope: 'Authenticated small-report binding; original CPIO bytes not inspected by this function',
    rawCpioCompared: false, ramdiskMetadataValidated: false, reports: CANDIDATE_PINS.reports,
    candidateRamdiskBoundToBootReport: true, candidateMemberNames: [...names],
    apexDirectoryInInitialRamdisk: names.has('apex'),
    firstStageRamdiskSubtreePresent: [...names].some(n => n === 'first_stage_ramdisk' || n.startsWith('first_stage_ramdisk/')),
    initialFallback: { conditionalPath: dt.ramdisk.fallbackInitial.conditionalSelectedPath,
      logicalMountPointsFromCandidateReport: profileLogical.map(e => e.mountPoint), actualSelectionKnown: false },
    forceNormalBootFallback: { conditionalPath: dt.ramdisk.fallbackForceNormalBoot.conditionalSelectedPath,
      visibleFileCount: dt.ramdisk.views.forceNormalBoot.length, actualBranchKnown: false },
    dtScenarios: scenarios,
    nativeParserEvidence: { run: fstabNative.run, passed: nativeControls.length, total: nativeControls.length,
      scope: fstabNative.scope, actualCandidateOrDtFstabParsed: false, xiaomiSelectionProven: false },
    ...CANDIDATE_CLOSED_GATES };
}

export function candidateSourceContract(sources) {
  for (const pin of CANDIDATE_PINS.sources) {
    if (!Buffer.isBuffer(sources[pin.id]) || sources[pin.id].length > CANDIDATE_LIMITS.sourceBytes
      || sha(sources[pin.id]) !== pin.sha256) throw new Error(`Pinned contract source differs: ${pin.id}`);
  }
  const observations = [];
  const record = (id, source, startLine, endLine, anchors) => {
    const excerpt = sources[source].toString('utf8').split('\n').slice(startLine - 1, endLine).join('\n');
    if (anchors.some(s => !excerpt.includes(s))) throw new Error(`Source contract anchor differs: ${id}`);
    observations.push({ id, source, startLine, endLine, excerptSha256: sha(excerpt) });
  };
  record('q-first-creates-apex', 'q-first', 161, 163, ['mount("tmpfs", "/apex", "tmpfs"', 'MS_NOEXEC | MS_NOSUID | MS_NODEV']);
  record('r-second-creates-apex', 'r-init', 642, 652, ['MountExtraFilesystems()', 'mount("tmpfs", "/apex", "tmpfs"']);
  record('q-private-is-propagation-only', 'q-ns', 48, 57, ['MS_PRIVATE', 'mount(nullptr, mount_point.c_str(), nullptr, mountflags, nullptr)', 'return false;']);
  record('q-namespaces-need-apex', 'q-ns', 90, 101, ['MakeShared("/", true /*recursive*/)', 'MakePrivate("/apex")']);
  record('q-namespace-failure-precedes-rc', 'q-init', 697, 706, ['if (!SetupMountNamespaces())', 'PLOG(FATAL)', 'LoadBootScripts(am, sm);']);
  record('r-force-normal-root-view', 'r-first', 279, 287, ['mkdir("/first_stage_ramdisk", 0755)', 'SwitchRoot("/first_stage_ramdisk")']);
  record('r-dt-success-not-merged', 'r-mount', 159, 172, ['if (!ReadFstabFromDt(&fstab))', 'ReadDefaultFstab(&fstab)', '!entry.fs_mgr_flags.first_stage_mount']);
  record('r-system-root-switch-is-conditional', 'r-mount', 454, 468, ['entry.mount_point == "/system"', 'if (system_partition == fstab_.end()) return true;', 'SwitchRoot("/system")']);
  record('r-switch-moves-mounts', 'r-switch', 72, 95, ['GetMounts(new_root)', 'MS_MOVE', 'chroot(".")']);
  for (const id of ['r-first', 'q-init']) {
    if (/mount\("tmpfs",\s*"\/apex"/.test(sources[id].toString())) throw new Error('Pinned cross-version APEX absence differs');
  }
  return { checked: true, kind: 'authenticated-source-text-contract', observations,
    apexTmpfsProvidedAtPinnedRFirstQNextCreationSites: false,
    qNamespaceSetupPrecedesBootScripts: true, directoryAloneSuppliesRequiredMount: false,
    rcOnlyCorrectionReachesPrerequisiteInTimeOnPinnedSource: false,
    ramdiskDirectoryPresenceProvesPostSystemSwitchPresence: false,
    conclusion: 'Unresolved cross-version mount prerequisite; no directory/path correction selected',
    sourceFunctionsExecuted: false, nativeSourceReplayImplemented: false, xiaomiBinaryEquivalenceProven: false };
}

export function verifyCandidateRamdisks(stockCpio, candidateGzip, reports) {
  const expected = CANDIDATE_PINS.candidate;
  if (candidateGzip.length !== expected.gzipBytes || sha(candidateGzip) !== expected.gzipSha256
    || sha(stockCpio) !== expected.stockCpioSha256) throw new Error('Pinned actual ramdisk bytes differ');
  const candidateCpio = gunzipSync(candidateGzip, { maxOutputLength: CANDIDATE_LIMITS.cpioBytes });
  if (sha(candidateCpio) !== expected.candidateCpioSha256) throw new Error('Pinned candidate CPIO differs');
  const compared = compareCandidateCpio(stockCpio, candidateCpio);
  if (compared.entries.length !== reports.profile.ramdisk.entries.length) throw new Error('Actual/report CPIO count differs');
  for (const [i, actual] of compared.entries.entries()) {
    const claimed = reports.profile.ramdisk.entries[i];
    const fields = CPIO_FIELDS.filter((_, n) => ![6, 12].includes(n)).map(k => actual.candidateFields[k]);
    if (claimed.name !== actual.name || claimed.sha256 !== actual.sha256
      || JSON.stringify(fields) !== JSON.stringify(claimed.metadataFieldsPreserved)
      || ['mode', 'uid', 'gid', 'mtime'].some(k => claimed[k] !== actual.candidateFields[k])) throw new Error('Actual/report CPIO metadata differs');
  }
  const parsed = inspectCandidateCpio(candidateCpio);
  const fstab = parsed.entries.find(e => e.name === 'fstab.qcom');
  if (sha(fstab.data) !== DT_PINS.payloads.candidateFstab.sha256) throw new Error('Actual candidate fstab differs');
  const logical = parseFstab(fstab.data.toString()).filter(e => e.managerFlags.includes('logical'));
  if (logical.length !== 5 || requiredMounts.some(p => logical.filter(e => e.mountPoint === p && e.managerFlags.includes('first_stage_mount')).length !== 1)) throw new Error('Actual candidate logical entries differ');
  return { ...compared, ramdiskMetadataValidated: true, candidateGzipSha256: sha(candidateGzip),
    candidateBoundToExistingBootComponent: true, logicalMountPoints: logical.map(e => e.mountPoint),
    nativeAospParserExecuted: false, candidateBytesModified: false, candidateImagesCreated: false };
}

// Registration establishes bounded baselines only; report/candidate authentication remains gated in main.
export async function registerCandidateInputs(inputs, errors, registrations) {
  const values = { loaded: {}, blobs: {}, candidate: {} };
  for (const entry of CANDIDATE_REQUIRED_INPUTS) {
    const row = { path: entry.path, maximum: entry.maximum, baseline: 'registered' };
    try {
      const filename = path.join(project, entry.path);
      if (entry.group === 'archive') values.archive = await inputs.track(filename, entry.maximum);
      else values[entry.group][entry.key] = await inputs.read(filename, entry.maximum);
    } catch (error) {
      row.baseline = error.code === 'ENOENT' || /\bENOENT\b/.test(error.inputIdentity?.reason ?? error.message) ? 'missing' : 'rejected';
      row.error = String(error.message ?? error).slice(0, 1024);
      if (error.inputIdentity) row.rejection = error.inputIdentity;
      errors.push(error);
    }
    registrations.push(row);
  }
  return values;
}

export function finalizeCandidateReport(report, errors, integrity, cleanupPassed, registrations = []) {
  const inputCoverage = CANDIDATE_REQUIRED_INPUTS.map(({ path: filename, maximum }) => ({
    ...registrations.find(r => r.path === filename), path: filename, maximum,
    baseline: registrations.find(r => r.path === filename)?.baseline ?? 'not-attempted',
    rehashed: integrity.filter(r => r.path === filename).length === 1 }));
  const requiredInputCoverageComplete = inputCoverage.every(r => r.baseline === 'registered');
  const inputRehashCompleted = requiredInputCoverageComplete && inputCoverage.every(r => r.rehashed);
  const result = { ...report, ...CANDIDATE_CLOSED_GATES, integrity, inputCoverage,
    requiredInputCoverageComplete, inputRehashCompleted,
    allInputsUnchanged: inputRehashCompleted && integrity.length > 0 && integrity.every(r => r.unchanged === true),
    temporaryCleanupPassed: cleanupPassed, errors: errors.map(e => String(e.message ?? e).slice(0, 4096)).slice(0, 32),
    historicalNeverallow: { statements: 5350, failures: 16, conflictingAllows: 8, solved: false } };
  result.auditCompleted = report.reportsAuthenticated === true && report.sourceContract?.checked === true
    && report.ramdisk?.rawCpioCompared === true && result.allInputsUnchanged && cleanupPassed && !result.errors.length;
  result.status = result.auditCompleted ? 'completed-offline-check-candidate-contract-unresolved' : 'blocked-offline-candidate-check-incomplete';
  return result;
}

export function candidateSummary(report, reportSha256) {
  return `Offline first-stage candidate contract: ${report.status}.\n\n`
    + `Report SHA-256: ${reportSha256}.\n\n`
    + `Actual CPIO comparison: ${report.ramdisk?.rawCpioCompared === true}; member metadata validated: ${report.ramdisk?.ramdiskMetadataValidated === true}. `
    + `Source contract checked: ${report.sourceContract?.checked === true}; small reports authenticated: ${report.reportsAuthenticated === true}. `
    + 'The existing candidate is unchanged. The pinned R-first/Q-next creation sites do not provide tmpfs /apex; Q namespace setup precedes RC loading. '
    + 'A directory or RC-only change does not satisfy that source prerequisite. Actual Xiaomi behavior, DT/fstab selection and all boot/readiness gates remain false or unknown.\n\n'
    + `Required input baselines complete: ${report.requiredInputCoverageComplete}; all inputs rehashed: ${report.inputRehashCompleted}; `
    + `inputs unchanged: ${report.allInputsUnchanged}; cleanup passed: ${report.temporaryCleanupPassed}. `
    + 'The pinned native-fstab baseline covers 7/7 synthetic controls only. No init, Android mount, phone action, candidate correction or image output. Historical neverallow 5350/16/8 remains unresolved.\n'
    + (report.errors.length ? `\nBlocked: ${report.errors.join('\n')}\n` : '');
}

export function writeCandidateReportPair(directory, report) {
  const json = Buffer.from(JSON.stringify(report, null, 2));
  const summary = Buffer.from(candidateSummary(report, sha(json)));
  const outputs = [['first-stage-candidate-contract.json', json], ['summary.md', summary]];
  for (const [name, bytes] of outputs) exclusiveWrite(path.join(directory, name), bytes, CANDIDATE_LIMITS.reportBytes);
  for (const [name, bytes] of outputs) {
    const filename = path.join(directory, name), st = fs.lstatSync(filename);
    if (!st.isFile() || st.nlink !== 1 || !fs.readFileSync(filename).equals(bytes)) throw new Error('Report pair readback differs');
  }
  return outputs.map(([file, bytes]) => ({ file, bytes: bytes.length, sha256: sha(bytes) }));
}

function canonical(directory) {
  for (let at = directory; ; at = path.dirname(at)) {
    if (!fs.lstatSync(at).isDirectory() || fs.lstatSync(at).isSymbolicLink()) throw new Error('Canonical ordinary directory required');
    if (at === path.dirname(at)) break;
  }
  if (fs.realpathSync(directory) !== directory) throw new Error('Canonical directory path required');
}
async function fetchCandidateSource(pin) {
  const url = `${CANDIDATE_PINS.coreRepository}/+/${CANDIDATE_PINS.revisions[pin.role]}/${pin.member}?format=TEXT`;
  let last;
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      const response = await fetch(url, { redirect: 'error', signal: AbortSignal.timeout(30000) });
      if (!response.ok) throw new Error(`Source ${pin.id}: HTTP ${response.status}`);
      if (Number(response.headers.get('content-length')) > CANDIDATE_LIMITS.responseBytes) throw new Error('Source response budget');
      const chunks = []; let size = 0;
      for await (const chunk of response.body) {
        size += chunk.length; if (size > CANDIDATE_LIMITS.responseBytes) throw new Error('Source response budget');
        chunks.push(Buffer.from(chunk));
      }
      const encoded = Buffer.concat(chunks).toString('latin1').replace(/\s/g, '');
      if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(encoded)) throw new Error('Noncanonical source encoding');
      const bytes = Buffer.from(encoded, 'base64');
      if (bytes.length > CANDIDATE_LIMITS.sourceBytes || sha(bytes) !== pin.sha256) throw new Error(`Source pin differs: ${pin.id}`);
      return bytes;
    } catch (error) { last = error; }
  }
  throw last;
}

export async function main() {
  requireCandidateRunner(); canonical(project); canonical(process.env.RUNNER_TEMP);
  if (process.argv.length > 3 || (process.argv[2] && process.argv[2] !== 'preflight')) throw new Error('Only hosted audit or preflight is supported');
  if (process.argv[2] === 'preflight') {
    validateDtProject(JSON.parse(fs.readFileSync(path.join(project, 'roms.json'))), JSON.parse(fs.readFileSync(path.join(project, 'port-plan.json'))));
    return;
  }
  const reportsDir = path.join(project, `${prefix}-reports`), evidenceDir = path.join(project, `${prefix}-evidence`);
  fs.mkdirSync(reportsDir, { mode: 0o700 });
  const inputs = new DtAuditInputs(), errors = [], registrations = [];
  const report = { schema: 1, run: process.env.GITHUB_RUN_ID, attempt: process.env.GITHUB_RUN_ATTEMPT,
    commit: process.env.GITHUB_SHA, scope: 'Read-only comparison of existing candidate CPIO to stock plus pinned R-first/Q-next source prerequisites',
    ...CANDIDATE_CLOSED_GATES, reportsAuthenticated: false, evidence: [] };
  let work, cleanupPassed = true, evidenceBytes = 0;
  try {
    // Attempt every restored/repository baseline independently before authentication or source fetching.
    const { archive: identity, loaded, blobs, candidate } = await registerCandidateInputs(inputs, errors, registrations);
    const archive = path.join(project, '.rom-cache/roms', `${DT_PINS.base.md5}.zip`);
    report.archive = identity;
    if (identity && (identity.md5 !== DT_PINS.base.md5 || identity.sha256 !== DT_PINS.base.sha256)) errors.push(new Error('Immutable selected vayu cache checksum differs'));
    if (errors.length) throw new Error('Required pinned input/cache missing or invalid; extraction not started');
    validateDtProject(JSON.parse(loaded['roms.json']), JSON.parse(loaded['port-plan.json']));
    const reports = authenticateCandidateReports(blobs);
    report.reportReview = reviewCandidateReports(reports); report.reportsAuthenticated = true;
    if (process.env.FIRST_STAGE_CANDIDATE_CONTRACT_TESTS !== 'success') throw new Error('Focused workflow tests must pass before source/cache analysis');
    const { manifest, gzip, cmdline } = candidate;
    if (!manifest.equals(blobs.profile)) throw new Error('Candidate manifest differs from exact profile report');
    if (cmdline.toString() !== `${reports.profile.cmdline.candidate}\n` || reports.boot.boot.header.cmdline !== reports.profile.cmdline.candidate) throw new Error('Candidate cmdline binding differs');
    fs.mkdirSync(evidenceDir, { mode: 0o700 });
    work = fs.mkdtempSync(path.join(process.env.RUNNER_TEMP, `${prefix}-`)); canonical(work);
    const sources = {};
    for (const pin of CANDIDATE_PINS.sources) {
      const bytes = await fetchCandidateSource(pin);
      evidenceBytes += bytes.length;
      if (evidenceBytes > CANDIDATE_LIMITS.evidenceBytes) throw new Error('Source evidence budget');
      const name = `${pin.id}.cpp`, target = path.join(evidenceDir, name);
      exclusiveWrite(target, bytes, CANDIDATE_LIMITS.sourceBytes);
      sources[pin.id] = await inputs.read(target);
      report.evidence.push({ file: name, bytes: bytes.length, sha256: sha(bytes) });
    }
    report.sourceContract = candidateSourceContract(sources);
    const query = (operation, value) => {
      requireCandidateRunner();
      return execFileSync('/usr/bin/dpkg-query', operation === 'owner' ? ['-S', value]
        : ['-W', '-f=${binary:Package}\t${Version}\t${Architecture}\t${Status}', value],
      { cwd: work, encoding: 'utf8', timeout: 30000, maxBuffer: 4096, env: { PATH: '/usr/bin:/bin', LANG: 'C', LC_ALL: 'C' } });
    };
    report.unzip = await inputs.trackPackageTool('/usr/bin/unzip', query);
    requireCandidateRunner();
    const boot = execFileSync(report.unzip.actual, ['-p', archive, 'boot.img'], { cwd: work, timeout: 60000,
      maxBuffer: 192 * MiB, env: { PATH: '/usr/bin:/bin', LANG: 'C', LC_ALL: 'C', TMPDIR: work } });
    if (boot.length !== DT_PINS.payloads.boot.bytes || sha(boot) !== DT_PINS.payloads.boot.sha256) throw new Error('Stock boot source differs');
    const split = splitBootV2(boot);
    if (!split.imageIdMatches || sha(split.parts.kernel) !== DT_PINS.payloads.kernel.sha256
      || sha(split.parts.dtb) !== DT_PINS.payloads.dtb.sha256) throw new Error('Stock boot component binding differs');
    const stockCpio = gunzipSync(split.parts.ramdisk, { maxOutputLength: CANDIDATE_LIMITS.cpioBytes });
    report.ramdisk = verifyCandidateRamdisks(stockCpio, gzip, reports);
    report.originalCacheOpenedReadOnly = true;
  } catch (error) { errors.push(error); }
  let integrity = [];
  try { integrity = await inputs.rehash(); } catch (error) { errors.push(error); }
  if (work) {
    try { canonical(work); fs.rmdirSync(work); } catch (error) { cleanupPassed = false; errors.push(error); }
  }
  const final = finalizeCandidateReport(report, errors, integrity, cleanupPassed, registrations);
  // An incomplete write never sets the flag; upload steps require the readback-verified pair.
  writeCandidateReportPair(reportsDir, final);
  if (process.env.GITHUB_OUTPUT) fs.appendFileSync(process.env.GITHUB_OUTPUT, 'pair_verified=true\n');
  if (!final.auditCompleted) process.exitCode = 1;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  main().catch(error => { console.error(String(error.message).slice(0, 4096)); process.exitCode = 1; });
}
