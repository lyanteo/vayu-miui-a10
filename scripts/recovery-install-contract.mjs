import * as fs from 'node:fs';
import * as path from 'node:path';
import * as os from 'node:os';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';

const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const compat = path.join(project, 'compat/recovery-install-contract');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const logical = ['system', 'system_ext', 'product', 'vendor', 'odm'];
const operationOrder = ['system', 'vendor', 'product', 'odm', 'system_ext'];
const small = 128 * 1024, sourceLimit = 256 * 1024;
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const assert = (condition, message) => { if (!condition) throw new Error(message); };
const closed = ['fileModelExecuted', 'fileModelReadbackValidated', 'activeRecoveryIdentified',
  'recoveryValidated', 'android10Validated', 'dynamicPartitionUpdaterValidated', 'installationAuthorized',
  'readyToPackage', 'readyToFlash', 'deviceBootTested'];

export function contractGates() {
  return Object.fromEntries([...closed, 'android10MountValidated', 'hardwareGeometryValidated',
    'finalPartitionAllocationValidated', 'romInitExecuted', 'updaterExecuted', 'recoveryExecuted',
    'hostBlockDevicesOpened', 'phonePartitionsWritten', 'currentPhoneSelinuxChanged', 'installerBuilt',
    'installable', 'completeRomAssembled'].map(key => [key, false]));
}

// The only local capability is bounded text/report validation. There is no native,
// image, updater or device mode. An Actions invocation additionally needs this exact
// repository and a canonical hosted temp root before even opening its text inputs.
export function requireContractEnvironment(env = process.env, platform = process.platform) {
  if (env.GITHUB_ACTIONS !== undefined || env.RUNNER_ENVIRONMENT !== undefined) {
    assert(platform === 'linux' && env.GITHUB_ACTIONS === 'true' && env.RUNNER_OS === 'Linux'
      && env.RUNNER_ENVIRONMENT === 'github-hosted' && env.GITHUB_REPOSITORY === 'lyanteo/vayu-miui-a10'
      && typeof env.RUNNER_TEMP === 'string' && path.isAbsolute(env.RUNNER_TEMP),
    'Exact lyanteo/vayu-miui-a10 GitHub-hosted Linux environment required for Actions text audit');
    canonicalDirectory(env.RUNNER_TEMP);
    return env.RUNNER_TEMP;
  }
  const root = platform === 'android' ? '/data/data/com.termux/files/usr/tmp/opencode' : os.tmpdir();
  return canonicalDirectory(root);
}

function canonicalDirectory(root) {
  assert(typeof root === 'string' && path.isAbsolute(root) && path.resolve(root) === root,
    'Canonical absolute ordinary directory required');
  assert(fs.realpathSync(root) === root && fs.lstatSync(root).isDirectory(), 'Canonical absolute ordinary directory required');
  return root;
}

// Reject every path component before open. O_NONBLOCK prevents a replacement FIFO
// from blocking; O_NOFOLLOW and fstat reject replacement links and special files.
export function readContractText(filename, limit = small) {
  assert(path.isAbsolute(filename) && path.resolve(filename) === filename
    && !/^[\s]*\/(?:dev|proc|sys)(?:\/|$)/.test(filename), 'Canonical non-device input path required');
  const parts = filename.split(path.sep).filter(Boolean);
  let current = path.parse(filename).root;
  for (let i = 0; i < parts.length; i++) {
    current = path.join(current, parts[i]);
    const st = fs.lstatSync(current);
    assert(!st.isSymbolicLink() && (i === parts.length - 1 ? st.isFile() : st.isDirectory()),
      'Ordinary text input without symlink components required');
    if (i === parts.length - 1) assert(st.nlink === 1 && st.size > 0 && st.size <= limit,
      'Bounded independent ordinary text input required');
  }
  const fd = fs.openSync(filename, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
  try {
    const before = fs.fstatSync(fd);
    assert(before.isFile() && before.nlink === 1 && before.size > 0 && before.size <= limit,
      'Bounded independent ordinary text input required');
    const bytes = Buffer.alloc(before.size);
    let at = 0;
    while (at < bytes.length) {
      const n = fs.readSync(fd, bytes, at, bytes.length - at, at);
      assert(n > 0, 'Text input truncated while reading'); at += n;
    }
    const after = fs.fstatSync(fd), named = fs.lstatSync(filename);
    assert(after.size === before.size && after.mtimeMs === before.mtimeMs && after.ctimeMs === before.ctimeMs
      && named.dev === after.dev && named.ino === after.ino && !named.isSymbolicLink(), 'Text input changed while reading');
    const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    assert(!text.includes('\0'), 'UTF-8 source or JSON text required; binary inputs are forbidden');
    return bytes;
  } finally { fs.closeSync(fd); }
}

export function authenticateContractReports(pins, supplied) {
  const reports = {};
  for (const pin of pins.reports) {
    const bytes = supplied[pin.id];
    assert(Buffer.isBuffer(bytes) && bytes.length === pin.bytes && bytes.length <= small && sha(bytes) === pin.sha256,
      `Pinned report bytes differ or are unavailable: ${pin.id}`);
    const value = JSON.parse(bytes);
    if (pin.id !== 'allocationIntegrity') assert(value.schema === 1 && value.run === pin.run, `Report schema/run differs: ${pin.id}`);
    reports[pin.id] = value;
  }
  return reports;
}

export function attestContractSources(pins, supplied) {
  const observations = [];
  for (const pin of pins.sources) {
    const bytes = supplied[pin.id];
    assert(Buffer.isBuffer(bytes) && bytes.length === pin.bytes && bytes.length <= sourceLimit && sha(bytes) === pin.sha256,
      `Pinned raw source bytes differ or are unavailable: ${pin.id}`);
    const lines = bytes.toString('utf8').split('\n');
    for (const anchor of pin.attestations) assert(lines[anchor.line - 1] === anchor.text,
      `Raw source attestation differs: ${pin.id}:${anchor.line}`);
    observations.push({ id: pin.id, tree: pins.trees[pin.tree], path: pin.path,
      sha256: pin.sha256, bytes: bytes.length, attestations: pin.attestations });
  }
  assert(supplied['teamwin-dynamic'].equals(supplied['aosp-dynamic']), 'Reviewed TeamWin/AOSP runtime source equality required');
  return observations;
}

export function attestContractTrees(pins, supplied) {
  return pins.commitEvidence.map(pin => {
    const bytes = supplied[pin.tree], expected = pins.trees[pin.tree];
    assert(Buffer.isBuffer(bytes) && bytes.length === pin.bytes && sha(bytes) === pin.sha256,
      `Pinned public commit metadata differs: ${pin.tree}`);
    const item = JSON.parse(bytes.toString('utf8').replace(/^\)\]\}'\n/, ''));
    assert((item.sha ?? item.commit) === expected.revision && (item.tree?.sha ?? item.tree) === expected.tree,
      `Reviewed source commit/tree differs: ${pin.tree}`);
    return { ...expected, metadataSha256: pin.sha256, metadataUrl: pin.url,
      scope: 'Public commit-to-tree metadata and separately hashed raw text; no image build attestation' };
  });
}

function indexFive(items, message) {
  assert(Array.isArray(items) && items.length === 5 && new Set(items.map(i => i.name)).size === 5
    && logical.every(name => items.some(item => item.name === name)), message);
  return Object.fromEntries(items.map(item => [item.name, item]));
}

// Input hashes already authenticate completed reports. These checks establish the
// relationship needed by this contract: raw filesystem prefix -> reserved partition
// size -> AVB-complete candidate hash, never a capacity sum -> stock geometry.
export function bindContractEvidence(reports, pins) {
  const { recovery, allocation, allocationIntegrity, candidate, stock } = reports;
  assert(recovery.status === 'static-image-and-updater-audited'
    && recovery.candidateRole === 'alternative-to-unidentified-active-recovery'
    && recovery.metadata.signatureVerifiedAgainstImage === true && recovery.binary.image.originalImageUnchanged === true
    && recovery.binary.image.sourceRevisionAttested === false && recovery.binary.image.elfFilesInspected === 246
    && recovery.updaterExecuted === false && recovery.hostBlockDevicesOpened === false
    && Object.values(recovery.gates).every(value => value === false), 'Recovery audit must remain static and unvalidated');
  for (const pin of pins.sources.filter(p => p.tree.startsWith('teamwin'))) {
    assert(recovery.sources.files.some(item => item.filename === pin.path && item.sha256 === pin.sha256
      && item.revision === pins.trees[pin.tree].revision), `Recovery report/source binding differs: ${pin.id}`);
  }
  const updater = recovery.binary.stockUpdater;
  assert(updater.sha256 === '791bc2108417397730ca8fa8d1e5d5ae6f89d6797366cab469d6db03042725d9'
    && updater.originalCacheUnchanged === true && updater.abi === 'ELF64-machine183'
    && updater.interpreter === null && updater.needed.length === 0
    && updater.dependencyReview.symbolParser === 2 && updater.dependencyReview.updaterExecuted === false
    && updater.stockScriptReusableUnchanged === false && updater.scriptContainsFirmwareWrites === true,
  'Exact stock updater static scope and nonreusable firmware-writing script required');
  assert(allocation.status === 'five-image-diagnostic-assembly-numeric-avb-reserves-verified-geometry-unproved'
    && allocation.optionSelected === false && allocation.liblpGeometryValidated === false
    && allocation.readyToPackage === false && allocation.sourceCachesAndArtifactsUnchanged === true
    && candidate.mode === 'complete' && candidate.status === 'complete-selected-candidate-integrity-chain-verified-offline'
    && candidate.partitionRun === allocation.run && candidate.partitionReportSha256 === pins.reports.find(p => p.id === 'allocation').sha256
    && candidate.logicalHashtreesVerified === true && candidate.sourceFilesUnchanged === true
    && candidate.temporaryPrivateKeysRemoved === true && candidate.readyToPackage === false
    && candidate.updaterExecuted === false && candidate.trustedBootChainValidated === false,
  'Completed allocation and AVB evidence must retain provisional offline scope');
  assert(allocationIntegrity.unchanged === true && allocationIntegrity.files.length === 11
    && allocationIntegrity.files.every(item => item.unchanged === true && item.sha256 === item.expectedSha256),
  'All eleven original allocation input checks required');
  const allocated = indexFive(allocation.images, 'Exactly five allocation measurements required');
  const signed = indexFive(candidate.images.filter(i => logical.includes(i.name)), 'Exactly five AVB logical candidates required');
  const filesystems = indexFive(candidate.preservedPayloads.filter(i => logical.includes(i.name)), 'Exactly five preserved filesystem prefixes required');
  const mounts = allocation.firstStage.logical;
  const images = logical.map(name => {
    const a = allocated[name], c = signed[name], f = filesystems[name];
    assert(c.bytes === a.partitionSizeBytes && c.bytes > 0 && c.bytes % 4096 === 0
      && c.aospPayloadOrHashtreeVerified === true && c.flags === 0 && f.bytes === a.filesystemBytes
      && f.sha256 === a.preservedPrefixSha256 && f.entireFilesystemBytesPreserved === true
      && f.payloadPrefixByteIdentical === true && f.filesystemMounted === false
      && candidate.sourceIntegrity.some(item => item.input === `avb-candidate-input/partitions/${name}.img`
        && item.sha256 === a.sha256 && item.unchanged === true)
      && mounts.filter(item => item.source === name && item.fsType === 'ext4'
        && item.managerFlags.includes('logical')).length === 1, `Candidate/prefix/allocation binding differs: ${name}`);
    return { name, file: `${name}.img`, fsType: 'ext4', bytes: c.bytes, sha256: c.sha256,
      filesystemBytes: f.bytes, filesystemSha256: f.sha256, rawSourceBytes: a.bytes, rawSourceSha256: a.sha256,
      payloadVerifiedByThisAudit: false };
  });
  const base = stock.results.filter(item => item.source.role === 'base');
  assert(base.length === 1 && base[0].checksum.sha256 === updater.zipChecksum.sha256
    && base[0].source.md5 === updater.source.md5 && base[0].originalCacheUnchanged === true
    && base[0].dynamicPartitionAudit.declaredGroupBytes === 9126805504
    && updater.dynamicPartitions.declaredGroupBytes === 9126805504
    && allocation.allocation.logicalPartitionBytes === images.reduce((sum, item) => sum + item.bytes, 0)
    && same(candidate.allocation, Object.fromEntries(Object.keys(candidate.allocation).map(key => [key, allocation.allocation[key]]))),
  'Selected stock OTA and numeric candidate allocation cross-report binding required');
  return { recovery: { buildId: recovery.metadata.candidate.buildId, imageSha256: recovery.binary.image.sha256,
    imageBytes: recovery.binary.image.bytes, stockUpdaterSha256: updater.sha256 }, images,
  group: { name: allocation.allocation.group, maximumBytes: allocation.allocation.groupLimitBytes, limitIsProjectChoice: true },
  logicalBytes: allocation.allocation.logicalPartitionBytes,
  sourceScope: 'Authenticated prior small reports only; image payloads and stock serialized geometry were not read' };
}

export function validateContractPlan(plan, evidence, pins) {
  const issues = [];
  const check = (condition, id, detail) => { if (!condition) issues.push({ id, detail }); };
  const exactKeys = (object, keys) => object && same(Object.keys(object).sort(), keys.sort());
  check(exactKeys(plan, ['schema', 'kind', 'target', 'android', 'candidateSelection', 'recovery', 'evidence',
    'model', 'group', 'images', 'operations', 'claims']), 'plan-shape', 'Exactly the bounded metadata contract fields are required');
  check(plan?.schema === 1 && plan.kind === 'offline-metadata-contract-only' && plan.target === 'vayu'
    && plan.android === '10' && plan.candidateSelection === 'provisional-relocation-option-unselected',
  'plan-scope', 'The provisional Android 10 vayu contract cannot select an installation option');
  check(same(plan?.recovery, evidence.recovery), 'recovery-identity', 'Recovery image and stock updater must match the reviewed audit');
  check(same(plan?.evidence, Object.fromEntries(pins.reports.map(p => [p.id, p.sha256]))),
    'evidence-identities', 'Every reviewed report SHA-256 is required');
  const model = { backend: 'ordinary-file-metadata-only', geometry: 'authenticated-serialized-stock-input-only',
    slots: 'preserve-and-report-all-original-copies-no-default-slot', import: 'MetadataBuilder::New(metadata, nullptr)',
    reader: 'retained-read-only-allowlisted-ordinary-file-descriptors',
    writer: 'WriteToImageFile(preopened-exclusive-new-ordinary-fd, metadata)', mapping: 'extent-table-model-only',
    deviceFallback: false, updatePartitionTable: false, flashPartitionTable: false, updaterExecution: false, payloadWrites: false };
  check(same(plan?.model, model), 'file-model-boundary', 'No default opener, device mapper, updater, payload writer or device writer is permitted');
  check(same(plan?.group, evidence.group), 'group-limit', 'The group maximum is the reviewed project choice, not a stock geometry measurement');
  const expectedImages = evidence.images.map(({ name, file, fsType, bytes, sha256 }) => ({ name, file, fsType, bytes, sha256 }));
  check(same(plan?.images, expectedImages), 'image-identities', 'Exactly the five AVB-complete ext4 candidates, relative filenames and allocation sizes are required');
  const expectedOps = [{ op: 'remove_all_groups' }, { op: 'add_group', name: evidence.group.name, maximumBytes: evidence.group.maximumBytes },
    ...operationOrder.map(name => ({ op: 'add', name, group: evidence.group.name, attributes: ['readonly'] })),
    ...operationOrder.map(name => ({ op: 'resize', name, bytes: evidence.images.find(item => item.name === name).bytes }))];
  check(same(plan?.operations, expectedOps), 'operation-sequence', 'Require the exact metadata-only remove/add/resize sequence and readonly partition attributes');
  check(exactKeys(plan?.claims, [...closed]) && closed.every(key => plan?.claims?.[key] === false),
    'unsupported-readiness-claim', 'All file model, recovery, installation, package, flash and boot claims must remain false');
  return { wellFormed: issues.length === 0, issues, acceptedForInstallation: false };
}

export function geometryRunReference(plan) {
  const run = plan?.stockLiblpGeometryAudit?.latestAttempt;
  return typeof run === 'string' && /^[1-9][0-9]*$/.test(run) ? run : 'not-declared';
}

export function contractBlockers(plan) {
  const blockers = [];
  const add = (id, satisfied, requirement) => { if (!satisfied) blockers.push({ id, requirement }); };
  add('project-not-ready', plan?.readyToPackage === true && plan?.status === 'ready-for-experimental-package'
    && Array.isArray(plan.unresolved) && plan.unresolved.length === 0, 'The current project has unresolved ROM requirements and readyToPackage=false');
  add('active-recovery-unknown', plan?.recoveryCompatibility?.recoveryBuildIdentified === true,
    'An identified active recovery build/hash is still absent; the official candidate is an alternative');
  add('stock-geometry-unreviewed', plan?.stockLiblpGeometryAudit?.stockMetadataGeometryKnown === true
    && plan.stockLiblpGeometryAudit.selectedRecoveryOtaGeometryLinked === true,
  'Review the sole-parent stock geometry run report, exact archive/member hashes, every metadata copy/slot and selected-OTA component binding');
  add('candidate-liblp-allocation-unvalidated', plan?.logicalLiblpAudit?.finalPartitionAllocationValidated === true,
    'Run the five exact sizes through pinned liblp on original decoded stock metadata, preserve geometry, validate/read back all extents and negative controls');
  add('recovery-runtime-unvalidated', plan?.recoveryCompatibility?.android10Validated === true
    && plan.recoveryCompatibility.dynamicPartitionUpdaterValidated === true,
  'Recovery Android 10 mounts, actual mapping/unmapping/force-writable handling, busy mappings, slot semantics, stash retry-marker state and storage I/O remain unvalidated');
  add('metadata-model-unexecuted', false,
    'A future hosted metadata-only ordinary-file harness must import using nullptr, replay reviewed builder operations, serialize to a new fd, read back and reject corruption/overflow/overlap controls');
  add('payload-codec-unvalidated', false,
    'Any later rawfile payload test must independently hash all five input/output streams and validate exact transfer-list v4/Brotli lengths and failure cases without executing a bundled updater');
  add('xiaomi-updater-source-equivalence-unknown', false,
    'Static ARM64 linkage and identical TeamWin/AOSP source do not prove Xiaomi updater function registration or runtime semantics');
  add('rom-integration-unvalidated', false,
    'First-stage/DT and Xiaomi binary equivalence, namespaces, stock-vayu Binder/framework/HAL, VINTF, AVB trust/rollback and plaintext/permissive boot remain separate');
  add('historical-neverallow-failures', false,
    'Retain the historical 5350 neverallows, 16 failed checks/eight allows; permissive runtime cannot make those checks pass');
  add('installation-outside-capability', false,
    'This text-only contract cannot authorize, execute or validate installation, flashing, recovery init, driver I/O or boot');
  return blockers;
}

function summary(report) {
  return '# Recovery installation prerequisite contract\n\n'
    + `Status: ${report.status}. Installation acceptance: false.\n\n`
    + 'This audit reads only bounded ordinary UTF-8 source and JSON reports. It never opens an image, executes an updater/recovery/init, or accesses device mappings.\n\n'
    + (report.evidence ? `Five prior candidate identities are bound to ${report.evidence.logicalBytes} allocated bytes. Their payloads were not read by this audit.\n\n` : '')
    + (report.contract ? `Candidate metadata contract well formed: ${report.contract.wellFormed}.\n\n` : '')
    + [...report.errors.map(error => `- Error (${error.stage}): ${error.message}`),
      ...report.blockers.map(item => `- ${item.id}: ${item.requirement}`),
      ...(report.contract?.issues ?? []).map(item => `- ${item.id}: ${item.detail}`)].join('\n') + '\n\n'
    + 'All recovery/installation/ROM package/flash/boot gates remain false. No workflow, artifact upload or dispatch is provided.\n';
}

function createOutput(filename, allowedRoot) {
  assert(path.dirname(filename) === allowedRoot && /^recovery-install-contract-[A-Za-z0-9_.-]+$/.test(path.basename(filename)),
    'A new recovery-install-contract-* directory immediately inside the permitted temporary root is required');
  fs.mkdirSync(filename, { mode: 0o700 });
  canonicalDirectory(filename);
  const stat = fs.lstatSync(filename);
  return { directory: filename, dev: stat.dev, ino: stat.ino, serial: 0 };
}

function outputDirectory(boundary) {
  const directory = canonicalDirectory(boundary.directory), stat = fs.lstatSync(directory);
  assert(stat.dev === boundary.dev && stat.ino === boundary.ino, 'Owned output directory identity changed');
  return directory;
}

function outputStat(boundary, filename) {
  assert(path.dirname(filename) === boundary.directory, 'Output path escaped the owned directory');
  outputDirectory(boundary);
  try { return fs.lstatSync(filename); }
  catch (error) { if (error.code === 'ENOENT') return null; throw error; }
}

const identityMatches = (stat, owned) => owned && stat.dev === owned.dev && stat.ino === owned.ino;

function ordinaryOwnedOutput(boundary, filename, identities, bounded = true) {
  const stat = outputStat(boundary, filename);
  if (stat === null) return null;
  assert(stat.isFile() && !stat.isSymbolicLink() && stat.nlink === 1
    && identities.some(owned => identityMatches(stat, owned)), 'Refused substituted, linked or unowned output');
  assert(fs.realpathSync(filename) === filename && (!bounded || stat.size <= small), 'Output path or size boundary changed');
  return stat;
}

// Unlink only a single, ordinary inode created by this invocation. A replacement
// link is never followed or removed. Cleanup failure remains a reported error.
function removeOwnedOutput(boundary, filename, identities, failures, context) {
  try {
    if (ordinaryOwnedOutput(boundary, filename, identities, false) !== null) fs.unlinkSync(filename);
    return true;
  } catch (error) {
    failures.push({ stage: 'output-cleanup', message: `${context}: ${path.basename(filename)}: ${error.message}`.slice(0, 512) });
    return false;
  }
}

// Every attempt, including a retry, writes a new exclusive no-follow temporary
// inode. rename never writes through an existing destination link. Existing
// destinations must additionally pass the same owned/nlink/type/size guard.
function replaceContractOutput(boundary, state, bytes) {
  const failures = [], destination = path.join(boundary.directory, state.name);
  let descriptor = null, temporary = null, owned = null, confirmed = false, expected = null;
  try {
    assert(Buffer.isBuffer(bytes) && bytes.length > 0 && bytes.length <= small, 'Bounded output bytes required on every attempt');
    ordinaryOwnedOutput(boundary, destination, state.identities);
    temporary = path.join(boundary.directory, `.${state.name}.${++boundary.serial}.tmp`);
    outputDirectory(boundary);
    descriptor = fs.openSync(temporary, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL
      | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK, 0o600);
    const initial = fs.fstatSync(descriptor);
    owned = { dev: initial.dev, ino: initial.ino };
    state.identities.push(owned);
    assert(initial.isFile() && initial.nlink === 1 && initial.size === 0, 'New independent ordinary output inode required');
    ordinaryOwnedOutput(boundary, temporary, [owned]);
    fs.writeFileSync(descriptor, bytes);
    const written = fs.fstatSync(descriptor);
    assert(written.isFile() && written.nlink === 1 && written.size === bytes.length
      && identityMatches(written, owned), 'Output descriptor identity, link count or length changed');
    ordinaryOwnedOutput(boundary, temporary, [owned]);
    fs.fsyncSync(descriptor);
    fs.closeSync(descriptor); descriptor = null;
    ordinaryOwnedOutput(boundary, destination, state.identities);
    fs.renameSync(temporary, destination);
    ordinaryOwnedOutput(boundary, destination, [owned]);
    assert(readContractText(destination).equals(bytes), 'Committed output bytes differ from the bounded attempt');
    state.identities = [owned];
    expected = { identity: owned, bytes: Buffer.from(bytes), sha256: sha(bytes) };
    confirmed = true;
  } catch (error) {
    failures.push({ stage: 'output-write', message: `${state.name}: ${error.message}`.slice(0, 512) });
  } finally {
    if (descriptor !== null) {
      try { fs.closeSync(descriptor); }
      catch (error) { failures.push({ stage: 'output-close', message: `${state.name}: ${error.message}`.slice(0, 512) }); }
    }
    if (temporary && owned) removeOwnedOutput(boundary, temporary, [owned], failures, 'temporary cleanup');
  }
  const ok = confirmed && failures.length === 0;
  return { ok, failures, expected: ok ? expected : null };
}

function verifyContractOutput(boundary, state) {
  assert(state.confirmed && state.expected, 'No confirmed output attempt is available');
  const destination = path.join(boundary.directory, state.name), expected = state.expected;
  assert(ordinaryOwnedOutput(boundary, destination, [expected.identity]) !== null, 'Confirmed output is missing');
  const bytes = readContractText(destination);
  assert(bytes.length === expected.bytes.length && sha(bytes) === expected.sha256 && bytes.equals(expected.bytes),
    'Final output content differs from its confirmed attempt');
  const after = ordinaryOwnedOutput(boundary, destination, [expected.identity]);
  assert(after !== null && after.size === expected.bytes.length, 'Confirmed output identity or length changed during pair validation');
}

// There are at most two independent attempts per output. Once any attempt fails,
// the audit stays incomplete. Remove all initial/unconfirmed files before retrying
// and remove exhausted outputs afterward; a failed removal is explicit evidence,
// not permission to truncate through an existing path.
function finalizeContractOutputs(report, boundary) {
  const states = ['recovery-install-contract.json', 'summary.md'].map(name => ({ name, identities: [], confirmed: false }));
  const attempts = [], cleanup = [], exhausted = [], pairChecks = [];
  const fail = failures => {
    if (failures.length) report.status = 'audit-incomplete';
    report.errors.push(...failures);
  };
  const bytesFor = state => Buffer.from(state.name.endsWith('.json') ? JSON.stringify(report, null, 2) + '\n' : summary(report));
  const attempt = (state, number) => {
    let result;
    try { result = replaceContractOutput(boundary, state, bytesFor(state)); }
    catch (error) { result = { ok: false, failures: [{ stage: 'output-serialization', message: `${state.name}: ${error.message}`.slice(0, 512) }] }; }
    state.confirmed = result.ok;
    state.expected = result.expected ?? null;
    state.lastAttempt = { file: state.name, attempt: number, confirmed: result.ok };
    attempts.push(state.lastAttempt);
    fail(result.failures.map(error => ({ ...error, message: `attempt ${number}: ${error.message}` })));
  };
  const remove = (state, context) => {
    const failures = [];
    const removed = removeOwnedOutput(boundary, path.join(boundary.directory, state.name), state.identities, failures, context);
    cleanup.push({ file: state.name, context, removed });
    state.confirmed = false;
    state.expected = null;
    if (removed) state.identities = [];
    fail(failures);
  };
  const checkPair = number => {
    const files = states.map(state => {
      const expectedSha256 = state.expected?.sha256 ?? null;
      if (!state.confirmed) return { file: state.name, confirmed: false, expectedSha256, reason: 'attempt-unconfirmed' };
      try {
        verifyContractOutput(boundary, state);
        return { file: state.name, confirmed: true, expectedSha256 };
      } catch (error) {
        state.confirmed = false;
        state.lastAttempt.confirmed = false;
        const message = `pass ${number}: ${state.name}: ${error.message}`.slice(0, 512);
        fail([{ stage: 'output-pair-validation', message }]);
        return { file: state.name, confirmed: false, expectedSha256, reason: error.message.slice(0, 160) };
      }
    });
    const complete = files.every(file => file.confirmed);
    pairChecks.push({ attempt: number, complete, files });
    return complete;
  };
  const exhaust = state => {
    if (!exhausted.includes(state.name)) {
      exhausted.push(state.name);
      fail([{ stage: 'output-exhausted', message: `${state.name}: both bounded output attempts exhausted` }]);
      remove(state, 'remove exhausted or unconfirmed output');
    }
  };
  for (const state of states) attempt(state, 1);
  if (!checkPair(1)) {
    report.status = 'audit-incomplete';
    for (const state of states) remove(state, 'invalidate initial output after failure');
    // Write the blocked JSON last so it includes any exhausted summary failure.
    for (const state of [...states].reverse()) {
      attempt(state, 2);
      if (!state.confirmed) exhaust(state);
    }
    // The later JSON retry can invalidate the earlier summary even when both
    // writers returned normally. Recheck the complete pair before finalizing.
    if (!checkPair(2)) for (const state of states) if (!state.confirmed) exhaust(state);
  }
  const outputDiagnostics = [];
  if (report.errors.some(error => error.stage.startsWith('output-'))) {
    const diagnostic = { status: 'audit-incomplete', installationAccepted: false, output: boundary.directory,
      errors: report.errors.slice(-12).map(error => ({ stage: error.stage, message: error.message.slice(0, 80) })),
      earlierErrorCount: Math.max(0, report.errors.length - 12), attempts, exhausted, cleanup, pairChecks,
      note: 'Output failure is sticky. A cleanup failure can leave an unconfirmed or stale path; output files alone are not a completed audit.' };
    // Keep a valid, bounded diagnostic, including cleanup results even if earlier
    // error messages must be represented by their count. Full errors are returned.
    while (Buffer.byteLength(JSON.stringify(diagnostic)) > 8192 && diagnostic.errors.length) {
      diagnostic.errors.shift(); diagnostic.earlierErrorCount++;
    }
    if (Buffer.byteLength(JSON.stringify(diagnostic)) > 8192) diagnostic.output = path.basename(boundary.directory);
    outputDiagnostics.push(JSON.stringify(diagnostic));
  }
  return { attempts, exhausted, cleanup, pairChecks, outputDiagnostics };
}

export function runContractAudit(options, env = process.env, platform = process.platform) {
  const allowedRoot = requireContractEnvironment(env, platform);
  const boundary = createOutput(options.output, allowedRoot), output = boundary.directory;
  const report = { schema: 1, kind: 'bounded-static-prerequisite-audit', status: 'audit-incomplete',
    acceptedForInstallation: false, gates: contractGates(), errors: [], blockers: contractBlockers({}),
    trackedInputs: [], inputsRehashed: false, imageBytesRead: 0, nativeProgramsExecuted: 0,
    artifactPolicy: 'Only this bounded JSON and Markdown are generated; no images or full inventories are copied' };
  let stage = 'inputs';
  const tracked = [];
  const read = (file, limit = small) => {
    const bytes = readContractText(file, limit);
    tracked.push({ file, bytes: bytes.length, sha256: sha(bytes), limit });
    assert(tracked.reduce((sum, item) => sum + item.bytes, 0) <= 2 * 1024 * 1024, 'Aggregate text input ceiling exceeded');
    return bytes;
  };
  try {
    report.validatorSourceSha256 = sha(read(fileURLToPath(import.meta.url)));
    const pins = JSON.parse(read(path.join(compat, 'pins.json')));
    const commits = Object.fromEntries(pins.commitEvidence.map(pin => [pin.tree, read(path.join(options.sourcesRoot, pin.file))]));
    const sources = Object.fromEntries(pins.sources.map(pin => [pin.id, read(path.join(options.sourcesRoot, `${pin.id}.txt`), sourceLimit)]));
    const supplied = Object.fromEntries(pins.reports.map(pin => [pin.id, read(path.join(options.reportsRoot, `vayu-reports-${pin.run}`, pin.file))]));
    const plan = JSON.parse(read(path.join(project, 'port-plan.json')));
    const candidateBytes = read(options.candidate ?? path.join(compat, 'candidate-plan.json'));
    const candidate = JSON.parse(candidateBytes);
    report.candidateContractSha256 = sha(candidateBytes);
    report.projectInputSha256 = tracked.find(item => item.file === path.join(project, 'port-plan.json')).sha256;
    report.blockers = contractBlockers(plan);
    report.geometryRunDeclaredByPlan = geometryRunReference(plan);
    for (const pin of pins.projectReferences) {
      const bytes = read(path.join(project, pin.file));
      assert(bytes.length === pin.bytes && sha(bytes) === pin.sha256, `Reviewed project reference differs: ${pin.file}`);
    }
    stage = 'source-attestations';
    report.sourceTrees = attestContractTrees(pins, commits);
    report.sources = attestContractSources(pins, sources);
    stage = 'report-bindings';
    report.reportPins = pins.reports;
    report.evidence = bindContractEvidence(authenticateContractReports(pins, supplied), pins);
    stage = 'candidate-contract';
    report.contract = validateContractPlan(candidate, report.evidence, pins);
    report.status = report.contract.wellFormed ? 'static-contract-bound-installation-blocked' : 'candidate-contract-rejected';
  } catch (error) { report.errors.push({ stage, message: error.message.slice(0, 1024) }); }
  // Rehash on both success and failure. Failure cannot retain a successful status.
  for (const input of tracked) {
    try {
      const bytes = readContractText(input.file, input.limit);
      assert(bytes.length === input.bytes && sha(bytes) === input.sha256, 'Tracked text input changed');
      report.trackedInputs.push({ file: input.file, bytes: input.bytes, sha256: input.sha256, unchanged: true });
    } catch (error) {
      report.trackedInputs.push({ file: input.file, bytes: input.bytes, sha256: input.sha256, unchanged: false });
      report.errors.push({ stage: 'input-rehash', message: `${path.basename(input.file)}: ${error.message}`.slice(0, 1024) });
    }
  }
  report.inputsRehashed = tracked.length > 0 && report.trackedInputs.every(item => item.unchanged);
  if (report.errors.length) report.status = 'audit-incomplete';
  const finalization = finalizeContractOutputs(report, boundary);
  return { report, output, ...finalization, exitCode: report.errors.length || !report.contract?.wellFormed ? 1 : 0 };
}

function main() {
  const values = {}, args = process.argv.slice(2);
  assert(args.length % 2 === 0, 'Usage: --reports-root PATH --sources-root PATH --output NEW_TEMP_PATH [--candidate PATH]');
  for (let i = 0; i < args.length; i += 2) {
    assert(['--reports-root', '--sources-root', '--output', '--candidate'].includes(args[i]) && !values[args[i]], 'Unknown or duplicate contract argument');
    values[args[i]] = args[i + 1];
  }
  assert(['--reports-root', '--sources-root', '--output'].every(key => typeof values[key] === 'string'), 'Reports, raw sources and a new output directory are required');
  const result = runContractAudit({ reportsRoot: path.resolve(values['--reports-root']), sourcesRoot: path.resolve(values['--sources-root']),
    output: path.resolve(values['--output']), ...(values['--candidate'] ? { candidate: path.resolve(values['--candidate']) } : {}) });
  for (const diagnostic of result.outputDiagnostics) console.error(diagnostic);
  console.log(`${result.report.status}; acceptedForInstallation=false; ${result.report.errors.length} errors; output=${result.output}`);
  process.exitCode = result.exitCode;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try { main(); } catch (error) { console.error(`Contract audit refused before input operations: ${error.message}`); process.exitCode = 1; }
}
