import * as fs from 'node:fs';
import * as path from 'node:path';
import { createHash } from 'node:crypto';
import { execFileSync, spawnSync } from 'node:child_process';
import { gzipSync } from 'node:zlib';
import { fileURLToPath } from 'node:url';
import { fileHash } from './cache.mjs';
import { parseReadelf } from './native-audit.mjs';
import { runtimeRoot, verifiedRuntimeInputs } from './prepare-runtime-inputs.mjs';
import { auditHostPrerequisites, requireRunner, RomTree, readRomProperty,
  qPropertyProvenance, hypotheticalPropertyBranches, propertyScenarios, fixtureProperties, propertyArea,
  parseLdConfig, selectLdConfig, selectLdSection, compileLdSection, namespaceAccessible, namespaceClosure,
  stageFile, finishStagedSymlinks, probeCommand, executionEvidence, negativeExecutionPassed,
  validateInstalledProvider } from './rom-namespace-audit.mjs';
import { ALLOCATION_PINS } from './logical-avb-allocation.mjs';

const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const reports = path.join(project, 'relocated-namespace-audit-reports');
const evidenceRoot = path.join(project, 'relocated-namespace-audit-evidence');
const inputRoot = path.join(project, 'relocated-namespace-audit-input');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const MiB = 1024 * 1024;
const skuName = 'ro.boot.product.hardware.sku';
const privateName = 'vayu-vendor-runtime';
const abis = [
  { abi: 'ELF32-machine40', directory: 'lib', arch: 'arm', linker: 'linker', target: 'armv7a-linux-androideabi29', qemu: 'qemu-arm-static' },
  { abi: 'ELF64-machine183', directory: 'lib64', arch: 'arm64', linker: 'linker64', target: 'aarch64-linux-android29', qemu: 'qemu-aarch64-static' },
];
export const RELOCATED_PINS = Object.freeze({
  allocationRun: '48045738217', allocationCommit: 'd85a2020329f762dea4c800ea932ad9ec13849d4',
  contractSha256: '70cbde0d36c6dca37a775416c70095568272065ca4814442262dd967350bc86b',
  allocationIntegritySha256: 'c6ef7414b33e924ba0eb8b5428ac4d9342e7d1cd7f03adc67ac747f11f4a65ec',
  vendorReportSha256: '292f27141a49d3fefcddf3c3f24ac2f8bff30bf7593bd5b39001a3c2ac1f7cd6',
  vendorRun: '48009325230', vendorCommit: '6885e205f2992da68fe0bb55ddb46fe58a54ddfb',
  systemCommit: 'bee48ad6f54bf93cb0e08035e0a5eb7dc7e59712',
  relocationCommit: 'c63667a329592b33430b3c6e06a4d178f84534c7',
  relocationReportSha256: 'aa8387f0881237d77eb8802d4a229d7e8f9d262f65cc55986ad6aa6d81be153a',
  systemReportSha256: '5d42aa6c8ae4b86fbd8910a9d3d1126bcaa4bd4a89433a23beabbbca8bb40171',
  baselineRun: '48046733908', baselineCommit: '825c674c3e5d810229f67c9d80b40584ae2af103',
  baselineReportSha256: 'a3a1a080eb49ac06e5021ce294eb5c4af860c27eda003dcb1b180c1dbc314359',
  configSha256: 'f9d691be00b3b949e608fdc989af16f603a6ffe383d5da819d2219ee6334dda2',
  helperSha256: '868f85f39d9eafedfb5e3badd63e095b3df214aa1863147410bfb2654d9d84a2',
  probeSha256: '3676c9edb630d36767e58ce67a67a325c4d210ce0dfd2d37394dd603f7ae7ab5',
  markerSha256: '6cc6c9cd840c7c2aa84a8f871d287e96e79be74ad59f13e4085b8650bae2bcda',
  currentPhoneObservationSha256: 'a784e2571ae0161a298bb31337d233a4ce5c39a1414a2c988e1ac1e3c858ad52',
});
export const CLOSED_GATES = Object.freeze({ optionSelected: false, namespaceValidated: false,
  fullRomNamespaceValidated: false, configSelectionAndSubsetExecutionValidated: false,
  actualInitPropertySelectionValidated: false, actualCandidateSkuKnown: false, romInitExecuted: false,
  firstStageMountsValidated: false, liblpGeometryValidated: false, finalPartitionAllocationValidated: false,
  selinuxPolicyAdapted: false, neverallowFailuresResolved: false, artValidated: false, frameworkHalTested: false,
  hardwareValidated: false, binderDriverIpcTested: false, vintfValidated: false, avbReady: false,
  readyToPackage: false, readyToFlash: false, deviceBootTested: false, phonePartitionsWritten: false,
  currentPhoneSelinuxChanged: false });
export const NETD_STARTUP_REFERENCE = Object.freeze({ revision: 'android-10.0.0_r47', matchesDonorBuildProvenance: false,
  files: Object.freeze({
    'libc/bionic/libc_init_dynamic.cpp': '7f0e95500c26b471f812fd560cde64b0adb3aef8fc559fbcdbe99f51d5533447',
    'libc/bionic/NetdClient.cpp': 'f1bafb8473f44cec8110bbc6e7aa4f1309062faf00cf378e008195a2e3fd59f2',
    'libdl/libdl.cpp': 'c62f34edef603429127e2f6408d23cfe3293172cc4ae573b4f582d425ace39c6',
    'linker/linker.cpp': 'd08cf923e13a0937d6218c1ba52287d9989df083401f9ba938ee87203d1fbcc5',
  }), caller: 'libc.so primary namespace; not the executable default namespace',
  requiredByLibc: false, requiredForRepresentativeFixture: true });
export const OVERLAY_HASHES = Object.freeze({
  '/vendor/lib/libalRnBRT_GL_GBWRAPPER.so': 'e831be79a9cf59cd84d533de1a5f23fc1471326e72a8e5b95fcba6b1a3946a8e',
  '/vendor/lib/libvayu_graphicbuffer_compat.so': '91b7c019bd8aaa15a7ab9fa5853525b5701851a50f09bb67c11aa5aedc6d7645',
  '/vendor/lib64/libalRnBRT_GL_GBWRAPPER.so': '17e18f8f01b723df1620f8548fe39ea44a3a539cd411e92f64b54b8bdf690b9a',
  '/vendor/lib64/libvayu_graphicbuffer_compat.so': '38c48a186d08e94d4a6d8725d001942942eaea1fac87ed586e5512f58db09fe8',
  '/vendor/lib/vndk/libstagefright_omx.so': 'fae4b8890a08606943885b667412398a7b43fa17498bed450bc6eae03b48c239',
  '/vendor/lib/vndk/libvayu_media_compat.so': 'f331872b62ae8cdeb4d5c7bf96638dd2e46ca52f53cd9df851d8c0d4ba036d10',
  '/vendor/etc/fstab.qcom': 'dd863280d5efc5ede94abda7d7af1589aef39e83fa1e30b69b218282ff7143ca',
});

export function finalizeRelocatedReport(report, failure) {
  if (failure) {
    report.status = 'conditional-relocated-subsets-blocked-rom-unvalidated';
    report.limitedRelocatedSubsetDiagnosticsCompleted = false;
    report.failure ??= { message: failure.message };
  }
  return Object.assign(report, CLOSED_GATES);
}

function relocatedSummary(report, failure, hostPrerequisitesOnly) {
  const routing = (report.scenarios ?? []).flatMap(scenario => (scenario.findings ?? [])
    .filter(item => item.kind === 'framework-direct-routing-gaps')
    .map(item => `${scenario.id}/${item.abi}/${item.namespace}: ${item.rootsWithGaps}/${item.roots} roots with closure gaps, ${item.providerSelectionMismatches ?? 'unmeasured'} relocated-provider selection mismatches (${item.status ?? 'unresolved'})`));
  return hostPrerequisitesOnly
    ? `# Relocated namespace host prerequisites\n\nHost tools verified=${report.hostPrerequisites?.ready === true}. ${failure ? `Blocked: ${failure.message}. ` : ''}No audit inputs, images, mounts or probes were opened. All ROM gates remain false.\n`
    : '# Conditional relocated namespace subsets\n\n'
      + `Allocation run ${RELOCATED_PINS.allocationRun}; limited relocated subsets completed=${report.limitedRelocatedSubsetDiagnosticsCompleted}. ${failure ? `Blocked: ${failure.message}.` : ''}\n\n`
      + (routing.length ? `Direct framework routing remains a separate result: ${routing.join('; ')}.\n\n` : 'Direct framework routing coverage is incomplete.\n\n')
      + 'Actual candidate SKU remains unknown. The absent branch and optional vayu value branch are hypothetical fixtures; current Android 16 phone observation cannot establish candidate Q init translation or selection. Historical run 48046733908 remains a failed actual replay with successful original-system hypothetical fixtures; that audit was not repeated.\n\n'
      + 'Five-image read-only source hashes, relocated aliases, direct SP-HAL/VNDK gaps and canonical/search/permitted path differences are separate evidence. No image was patched. ART, HAL, SELinux, first-stage, geometry, AVB trust, hardware and boot remain unvalidated. The relocation option stays unselected; all ROM/package/flash/device gates remain false. Full inventories and traces are in the separate GitHub evidence artifact.\n';
}

export function writeFinalRelocatedOutputs(report, failure, { reportPath, summaryPath,
  writeFileSync = fs.writeFileSync, removeFileSync = filename => fs.rmSync(filename, { force: true }),
  diagnostic = message => console.error(message), hostPrerequisitesOnly = false } = {}) {
  let finalFailure = failure;
  const recordOutputFailure = (output, error, attempt) => {
    const message = String(error?.message ?? error).slice(0, 300);
    report.finalOutputFailures ??= [];
    report.finalOutputFailures.push({ output, attempt, message });
    finalFailure ??= new Error(`Final ${output} write failed: ${message}`);
    finalizeRelocatedReport(report, finalFailure);
  };
  const discardUnconfirmedOutput = (output, filename) => {
    let removed = false;
    try {
      removeFileSync(filename); removed = true;
    } catch (error) {
      recordOutputFailure(`${output} removal`, error, 2);
    }
    diagnostic(`Final ${output} output was not confirmed after two write attempts; ${removed
      ? 'any partial or stale file was removed' : 'a partial or stale file may remain because removal failed'}. Blocked: ${finalFailure.message}`.slice(0, 600));
  };

  // Retry both outputs once: a failed write may have persisted success bytes
  // before throwing. Any retry must replace them with the final blocked state.
  for (let attempt = 1; attempt <= 2; attempt++) {
    finalizeRelocatedReport(report, finalFailure);
    let summaryWritten = false, reportWritten = false;
    try {
      writeFileSync(summaryPath, relocatedSummary(report, finalFailure, hostPrerequisitesOnly));
      summaryWritten = true;
    } catch (error) {
      recordOutputFailure('summary', error, attempt);
      if (attempt === 2) discardUnconfirmedOutput('summary', summaryPath);
    }

    try {
      writeFileSync(reportPath, JSON.stringify(report, null, 2));
      reportWritten = true;
    } catch (error) {
      recordOutputFailure('report', error, attempt);
      if (attempt === 2) discardUnconfirmedOutput('report', reportPath);
    }
    if (summaryWritten && reportWritten) break;
  }
  return finalFailure;
}

export function finishRelocatedAudit(report, failure, { work, mounted = [], removeWork = fs.rmSync, ...outputOptions } = {}) {
  if (work && !mounted.length) {
    report.cleanup ??= { allImageMountsReleased: true, errors: [] };
    try {
      removeWork(work, { recursive: true, force: true });
      report.cleanup.temporaryDirectoryRemoved = true;
    } catch (error) {
      report.cleanup.temporaryDirectoryRemoved = false;
      report.cleanup.errors.push(`Temporary audit directory removal failed: ${String(error?.message ?? error).slice(0, 300)}`);
      failure ??= new Error('Temporary audit directory cleanup failed');
    }
  }
  const finalFailure = writeFinalRelocatedOutputs(report, failure, outputOptions);
  if (finalFailure) process.exitCode = 1;
  return finalFailure;
}

export function requireRelocatedRunner(env, platform, arch, uid) {
  requireRunner(env, platform, arch, uid);
  if (env.GITHUB_WORKSPACE !== project || typeof env.GITHUB_SHA !== 'string' || env.GITHUB_SHA.length !== 40 || !/^[a-f0-9]+$/.test(env.GITHUB_SHA)
    || !path.isAbsolute(env.RUNNER_TEMP ?? '') || path.normalize(env.RUNNER_TEMP) !== env.RUNNER_TEMP) throw new Error('Exact hosted workspace, commit and absolute normalized RUNNER_TEMP required');
  return true;
}

// Never follow an Android or input symlink using the host root. RomTree is used
// for image paths; this stricter helper is only for independent host files.
function realDirectory(root) {
  if (!path.isAbsolute(root) || path.normalize(root) !== root) throw new Error('Unsafe host root');
  let current = path.parse(root).root;
  for (const part of root.slice(current.length).split('/').filter(Boolean)) {
    current = path.join(current, part);
    const stat = fs.lstatSync(current);
    if (!stat.isDirectory() || stat.isSymbolicLink()) throw new Error('Host input root has a symlink or non-directory ancestor');
  }
  return root;
}

export function confinedInput(root, member) {
  if (typeof member !== 'string' || !/^[A-Za-z0-9_./+@-]+$/.test(member) || member.includes('\n')
    || member.split('/').some(part => !part || ['.', '..'].includes(part))) {
    throw new Error(`Unsafe confined input path: ${typeof member === 'string' ? JSON.stringify(member.slice(0, 240)) : '<non-string>'}`);
  }
  realDirectory(root);
  let current = root;
  const parts = member.split('/');
  for (const [index, part] of parts.entries()) {
    current = path.join(current, part);
    const stat = fs.lstatSync(current);
    if (stat.isSymbolicLink() || (index < parts.length - 1 ? !stat.isDirectory() : !stat.isFile() || stat.nlink !== 1)) throw new Error('Independent regular input without symlink parents required');
  }
  return current;
}

export function relocatedPath(filename) {
  if (!/^\/system\/(?:lib|lib64)\/vayu-vendor-runtime\/[A-Za-z0-9+_.@-]+\.so$/.test(filename)) throw new Error('Exact legacy private provider path required');
  return filename.replace(/^\/system\//, '/system_ext/');
}

export function inputSpecs() {
  return { 'allocation/partition-assembly.json': RELOCATED_PINS.contractSha256,
    'components/partition-manifest.json': RELOCATED_PINS.contractSha256,
    'allocation/source-integrity.json': RELOCATED_PINS.allocationIntegritySha256,
    'relocation/system-ext-runtime-relocation.json': RELOCATED_PINS.relocationReportSha256,
    'system/system-assembly.json': RELOCATED_PINS.systemReportSha256,
    'vendor/vendor-assembly.json': RELOCATED_PINS.vendorReportSha256,
    'baseline/rom-namespace-audit.json': RELOCATED_PINS.baselineReportSha256,
    ...Object.fromEntries(Object.entries(ALLOCATION_PINS.images).map(([name, pin]) => [`components/${name}.img`, pin.sha256])) };
}

export function validatePinnedReportBytes(loaded, specs) {
  for (const [member, expected] of Object.entries(specs).filter(([member]) => member.endsWith('.json'))) {
    const bytes = loaded[member];
    if (!Buffer.isBuffer(bytes) || bytes.length > 2 * MiB || sha(bytes) !== expected) throw new Error(`Pinned report bytes differ: ${member}`);
  }
  return true;
}

export function validateIdenticalManifest(contract, manifest) {
  if (!Buffer.isBuffer(contract) || !Buffer.isBuffer(manifest) || !contract.equals(manifest)) throw new Error('Manifest must be byte-identical to allocation contract');
  return true;
}

export function decodeSourceReports(loaded) {
  const specs = inputSpecs();
  validatePinnedReportBytes(loaded, specs);
  validateIdenticalManifest(loaded['allocation/partition-assembly.json'], loaded['components/partition-manifest.json']);
  const sources = Object.fromEntries(Object.entries({ contract: 'allocation/partition-assembly.json', integrity: 'allocation/source-integrity.json',
    relocation: 'relocation/system-ext-runtime-relocation.json', system: 'system/system-assembly.json', vendor: 'vendor/vendor-assembly.json', baseline: 'baseline/rom-namespace-audit.json' })
    .map(([name, member]) => [name, JSON.parse(loaded[member])]));
  validateSources(sources);
  return sources;
}

export function validateSources({ contract, integrity, relocation, system, vendor, baseline }) {
  if (contract?.schema !== 1 || contract.run !== RELOCATED_PINS.allocationRun || contract.commit !== RELOCATED_PINS.allocationCommit
    || contract.target !== 'vayu' || contract.android !== '10' || contract.optionSelected !== false
    || contract.status !== 'five-image-diagnostic-assembly-numeric-avb-reserves-verified-geometry-unproved'
    || contract.logicalImageAssemblyComplete !== true || contract.sourceCachesAndArtifactsUnchanged !== true
    || contract.numericReserveOnly !== true || contract.outputImageHashesEqualSource !== true
    || ['namespaceValidated', 'romInitExecuted', 'readyToPackage', 'readyToFlash', 'deviceBootTested', 'liblpGeometryValidated',
      'avbReady', 'finalPartitionAllocationValidated', 'phonePartitionsWritten'].some(key => contract[key] !== false)) throw new Error('Exact provisional five-image allocation and closed gates required');
  if (contract.images?.length !== 5 || new Set(contract.images.map(item => item.name)).size !== 5
    || contract.allocation?.logicalPartitionBytes !== 7488376832 || contract.allocation.groupLimitBytes !== 9122611200
    || contract.allocation.liblpGeometryValidated !== false || contract.allocation.finalPartitionAllocationValidated !== false) throw new Error('Five measured images and numeric-only allocation required');
  for (const [name, pin] of Object.entries(ALLOCATION_PINS.images)) {
    const item = contract.images.find(value => value.name === name);
    if (item?.bytes !== pin.bytes || item.sha256 !== pin.sha256 || item.entireSourceImageByteIdentical !== true
      || item.numericReserveOnly !== true || item.liblpGeometryValidated !== false || item.avbReady !== false) throw new Error(`Pinned image differs: ${name}`);
  }
  const upstream = { 'partitions/partition-assembly.json': ALLOCATION_PINS.partition.reportSha256,
    'partitions/partition-manifest.json': ALLOCATION_PINS.partition.reportSha256,
    'partitions/source-integrity.json': ALLOCATION_PINS.partition.integritySha256,
    'relocation/system-ext-runtime-relocation.json': ALLOCATION_PINS.relocation.reportSha256,
    'relocation/relocation-manifest.json': ALLOCATION_PINS.relocation.reportSha256,
    'relocation/source-integrity.json': ALLOCATION_PINS.relocation.integritySha256,
    ...Object.fromEntries(Object.entries(ALLOCATION_PINS.images).map(([name, pin]) => [`${pin.directory}/${name}.img`, pin.sha256])) };
  if (integrity?.unchanged !== true || integrity.checkedAfterFailure !== false || integrity.files?.length !== 11
    || new Set(integrity.files.map(item => item.input)).size !== 11
    || integrity.files.some(item => typeof item.input !== 'string' || item.unchanged !== true || item.sha256 !== item.expectedSha256
      || upstream[item.input?.replace(/^logical-avb-allocation-input\//, '')] !== item.sha256
      || !item.input.startsWith('logical-avb-allocation-input/'))) throw new Error('Successful unchanged eleven-input allocation evidence required');
  if (relocation?.run !== '48037592728' || relocation.commit !== RELOCATED_PINS.relocationCommit
    || relocation.schema !== 1 || relocation.target !== 'vayu' || relocation.android !== '10'
    || relocation.status !== 'provisional-runtime-relocation-built-content-verified-compatibility-unproved'
    || relocation.optionSelected !== false || relocation.realRuntimeProviders !== 586
    || relocation.providersPerAbi?.['ELF32-machine40'] !== 293 || relocation.providersPerAbi?.['ELF64-machine183'] !== 293
    || relocation.originalLinkerConfigBytesPreserved !== true || relocation.mountCleanupPassed !== true
    || relocation.filesystemCheck !== 'passed' || relocation.productVendorOdmModified !== false
    || system?.run !== '48008314146' || system.changes?.length !== 586 || system.runtimeFilesInstalled !== 586
     || system.linkerConfig?.sha256 !== RELOCATED_PINS.configSha256) throw new Error('Pinned relocation and 586-provider source changes map required');
  if (vendor?.run !== RELOCATED_PINS.vendorRun || vendor.commit !== RELOCATED_PINS.vendorCommit
    || vendor.image?.sha256 !== ALLOCATION_PINS.images.vendor.sha256
    || vendor.image?.bytes !== ALLOCATION_PINS.images.vendor.bytes || vendor.appliedToVendorImage !== true
    || vendor.candidateVendorImageBuilt !== true || vendor.installedInRom !== false || vendor.overlayFiles !== 7
    || vendor.changes?.length !== 7 || Object.entries(OVERLAY_HASHES).some(([filename, expected]) => {
      const relative = filename.replace(/^\/vendor\//, '');
      return vendor.changes.find(item => item.path === relative)?.sha256 !== expected;
    })) throw new Error('Combined vendor image and seven overlay hashes differ from pinned vendor assembly');
  const paths = new Set();
  for (const item of system.changes) { validateInstalledProvider(item); if (paths.has(item.path)) throw new Error('Duplicate provider path'); paths.add(item.path); }
  for (const abi of abis) if (system.changes.filter(item => item.abi === abi.abi).length !== 293) throw new Error('293 providers per ABI required');
  if (baseline?.run !== RELOCATED_PINS.baselineRun || baseline.hypotheticalDiagnosticsCompleted !== true
    || baseline.diagnosticsCompleted !== false || baseline.propertyProvenance?.fileReplayComplete !== false
    || baseline.propertyProvenance.bootPropertyStates?.[skuName]?.state !== 'unknown'
    || ['namespaceValidated', 'actualInitPropertySelectionValidated', 'readyToPackage', 'readyToFlash', 'deviceBootTested'].some(key => baseline[key] !== false)
    || baseline.scenarios?.find(item => item.id === 'hypothetical-sku-absent')?.fixtureDiagnosticsPassed !== true) throw new Error('Historical failed actual replay with successful hypothetical fixtures required');
  return system.changes;
}

function toolPath(host, name) {
  const item = host.tools[name];
  if (item?.status !== 'verified' || !path.isAbsolute(item.realPath ?? '')) throw new Error(`Verified absolute host tool required: ${name}`);
  return item.realPath;
}

async function hostPrerequisites() {
  const host = await auditHostPrerequisites();
  // e2fsck is the only extra executable needed by this read-only follow-up.
  let fsck;
  for (const candidate of ['/usr/sbin/e2fsck', '/sbin/e2fsck']) {
    if (!fs.existsSync(candidate)) continue;
    try {
      const realPath = fs.realpathSync(candidate), stat = fs.statSync(realPath);
      const fd = fs.openSync(realPath, 'r'), header = Buffer.alloc(20);
      try { fs.readSync(fd, header, 0, 20, 0); } finally { fs.closeSync(fd); }
      if (!stat.isFile() || !(stat.mode & 0o111) || header.subarray(0, 6).toString('hex') !== '7f454c460201' || header.readUInt16LE(18) !== 62) throw new Error('e2fsck must be an executable x86_64 host ELF');
      const version = spawnSync(realPath, ['-V'], { encoding: 'utf8', timeout: 10000, env: host.executionEnvironment });
      if (version.error || version.signal || version.status !== 0 || !/^e2fsck \d/.test(`${version.stderr ?? ''}${version.stdout ?? ''}`)) throw new Error(`Wrong or unusable e2fsck at ${realPath}`);
      fsck = { status: 'verified', path: candidate, realPath, bytes: stat.size, sha256: await fileHash(realPath), version: `${version.stderr ?? ''}${version.stdout ?? ''}`.trim() };
    } catch (error) {
      fsck = { status: 'invalid', path: candidate, blocker: error.message };
      host.blockers.push({ tool: 'e2fsck', code: 'HOST_TOOL_INVALID', message: error.message });
    }
    break;
  }
  host.tools.e2fsck = fsck ?? { status: 'missing' };
  if (!fsck) host.blockers.push({ tool: 'e2fsck', code: 'HOST_TOOL_MISSING', message: 'Missing /usr/sbin/e2fsck or /sbin/e2fsck' });
  host.ready = host.blockers.length === 0;
  fs.writeFileSync(path.join(reports, 'host-prerequisites.json'), JSON.stringify(host, null, 2));
  return host;
}

export function readOnlyMountEvidence(text, views, expectedImages, backingFile = device => {
  const name = path.posix.basename(device);
  return fs.readFileSync(`/sys/block/${name}/loop/backing_file`, 'utf8').trim();
}) {
  const decode = value => value.replace(/\\(040|011|012|134)/g, (_, octal) => String.fromCharCode(parseInt(octal, 8)));
  const records = text.trim().split('\n').filter(Boolean).map(line => {
    const [left, right] = line.split(' - '), fields = left.split(' '), superFields = right?.split(' ') ?? [];
    return { target: decode(fields[4] ?? ''), root: fields[3], options: fields[5]?.split(',') ?? [],
      device: fields[2], filesystem: superFields[0], source: superFields[1], superOptions: superFields[2]?.split(',') ?? [] };
  });
  return Object.entries(views).map(([name, target]) => {
    const matches = records.filter(item => item.target === target), item = matches[0];
    if (matches.length !== 1 || item.root !== '/' || item.filesystem !== 'ext4' || !/^\/dev\/loop\d+$/.test(item.source ?? '')
      || !['ro', 'nosuid', 'nodev', 'noexec'].every(flag => item.options.includes(flag)) || !item.superOptions.includes('ro')) throw new Error(`Read-only ext4 loop mount not established: ${name}`);
    const backing = decode(backingFile(item.source));
    if (!path.isAbsolute(backing) || path.normalize(backing) !== backing || backing !== expectedImages[name]) throw new Error(`Loop device backing file differs from pinned image: ${name}`);
    return { name, ...item, backingFile: backing, verifiedFrom: ['/proc/self/mountinfo', `/sys/block/${path.posix.basename(item.source)}/loop/backing_file`], noloadRequested: true };
  });
}

export function validateControlManifestPaths(root, manifest) {
  if (!Array.isArray(manifest?.files) || manifest.files.length > 2000) throw new Error('Bounded stock-control inventory required');
  for (const item of manifest.files) confinedInput(root, item?.path);
  return manifest;
}

async function verifiedControlInputs() {
  const manifestFile = confinedInput(runtimeRoot, 'manifest.json');
  if (fs.statSync(manifestFile).size > 2 * MiB) throw new Error('Oversized stock-control manifest');
  const manifest = JSON.parse(fs.readFileSync(manifestFile));
  validateControlManifestPaths(runtimeRoot, manifest);
  return verifiedRuntimeInputs();
}

function saveEvidence(name, value) {
  const bytes = Buffer.from(typeof value === 'string' ? value : JSON.stringify(value));
  fs.writeFileSync(path.join(evidenceRoot, `${name}.gz`), gzipSync(bytes));
  return { filename: `${name}.gz`, uncompressedBytes: bytes.length, sha256: sha(bytes) };
}

function elfReader(tree, host) {
  const cache = new Map();
  return filename => {
    if (cache.has(filename)) return cache.get(filename);
    const item = tree.file(filename);
    if (!item) return null;
    const fd = fs.openSync(item.physical, 'r'), header = Buffer.alloc(20);
    let size;
    try { size = fs.readSync(fd, header, 0, 20, 0); } finally { fs.closeSync(fd); }
    if (size !== 20 || header.subarray(0, 4).toString('hex') !== '7f454c46' || header[5] !== 1) { cache.set(filename, null); return null; }
    const text = execFileSync(toolPath(host, 'readelf'), ['--wide', '--dynamic', item.physical], { encoding: 'utf8', maxBuffer: 2 * MiB });
    const parsed = parseReadelf(text);
    const result = { path: item.logical, abi: `ELF${header[4] === 2 ? 64 : 32}-machine${header.readUInt16LE(18)}`,
      needed: parsed.needed, soname: parsed.soname, runpath: text.match(/\(RUNPATH\).*?\[([^\]]*)\]/)?.[1].split(':') ?? [] };
    cache.set(filename, result); return result;
  };
}

export function canonicalModel(config, section, directory, vndkVersion, tree) {
  const model = compileLdSection(config, section, directory, vndkVersion);
  for (const ns of Object.values(model.namespaces)) { ns.declaredSearch = ns.search; ns.search = ns.search.map(value => tree.directory(value)).filter(Boolean); }
  return model; // permitted.paths deliberately stays literal.
}

export function compareProvider(item, observed) {
  const expected = relocatedPath(item.path);
  if (observed?.canonical !== expected || observed.sha256 !== item.sha256 || observed.bytes !== item.bytes || observed.abi !== item.abi) throw new Error(`Relocated provider identity or canonical path differs: ${item.path}`);
  return { legacy: item.path, historicalCanonical: item.path, canonical: expected, sha256: observed.sha256, abi: observed.abi,
    bytes: observed.bytes, contentPreserved: true, canonicalPathChanged: true };
}

export function historicalExpectation(baseline, abi, role) {
  const result = baseline.scenarios.find(item => item.id === 'hypothetical-sku-absent')?.runtimeResults
    .find(item => item.abi === abi && item.role === role && item.mode === 'baseline' && item.passed);
  if (!result?.expected?.cxx || !result.expected.log) throw new Error('Successful historical role/ABI expectation missing');
  const convert = value => value.includes(`/${privateName}/`) ? relocatedPath(value) : value;
  return { before: result.expected, after: { ...result.expected, cxx: convert(result.expected.cxx), log: convert(result.expected.log) } };
}

export function conditionalScenarios(read, vendorAndroidVersion, suppliedSku = 'vayu') {
  const actual = qPropertyProvenance(read, { vendorAndroidVersion });
  const branches = hypotheticalPropertyBranches(read, actual, { vendorAndroidVersion, suppliedSku });
  const scenarios = propertyScenarios(actual, branches).filter(item => item.bootBranch && item.id !== 'hypothetical-vndk30');
  for (const scenario of scenarios) if (scenario.bootAssumption.state === 'value') scenario.assumptionOrigin = {
    value: suppliedSku, valueMatchesCurrentPhoneObservation: suppliedSku === 'vayu', currentPhoneSdk: 36, currentPhoneObservedSku: 'vayu',
    currentPhoneObservationSha256: RELOCATED_PINS.currentPhoneObservationSha256,
    currentPhoneObservationIsCandidateProof: false, candidateCarryoverIsAssumption: true,
    kernelCmdlineReadable: false, bootconfigAvailable: false };
  return { actual, branches, scenarios };
}

function closureSummary(closure) {
  return { nodes: closure.nodes.length, edges: closure.edges.length, missingEdges: closure.missing.length,
    missingExamples: closure.missing.slice(0, 12), relocationValidated: false };
}

// NetdClient.cpp calls dlopen from libc's constructor. Q do_dlopen uses the
// caller library's primary namespace. Keep this optional startup request and
// its full dependency closure separate from the probe's required roots. Never
// pool their providers or reinterpret a missing DT_NEEDED edge as optional.
export function probeNamespaceClosures({ section, abi, inspect, resolveFile }) {
  const required = namespaceClosure({ section, abi,
    roots: ['libc++.so', 'liblog.so', 'libc.so', 'libdl.so', 'libm.so'].map(name => ({ name })), inspect, resolveFile });
  const callers = required.nodes.filter(item => item.soname === 'libc.so');
  const executableRequest = namespaceClosure({ section, abi, roots: [{ name: 'libnetd_client.so' }], inspect, resolveFile });
  const caller = callers.length === 1 ? { path: callers[0].path, namespace: callers[0].namespace } : null;
  const closure = caller ? namespaceClosure({ section, abi, initialNamespace: caller.namespace,
    roots: [{ name: 'libnetd_client.so' }], inspect, resolveFile }) : null;
  return { required, startup: { caller, closure, executableRequest, requiredByLibc: false,
    requiredForRepresentativeFixture: true, modeledWithFreshCallerNamespace: true,
    arbitraryLoadedStateModeled: false, callerResolutionBlocker: caller ? null : 'Unique required libc caller not established' } };
}

// Each ABI and role keeps its own failure boundary. A missing required edge in
// one role must not hide the other role's or ABI's static and safe probe evidence.
export async function diagnoseConditionalScenario({ tree, inspect, stagePaths, parsed, scenario, providers,
  baseline, fullClosures, prepareAndRun }) {
  scenario.runtimeBlockers = [];
  scenario.abiDiagnostics = [];
  const blocked = (abi, role, phase, error) => scenario.runtimeBlockers.push({ abi: abi.abi, role, phase,
    message: String(error?.message ?? error).slice(0, 300) });
  for (const abi of abis) {
    const expectations = {}, coverage = { abi: abi.abi, rolesAnalyzed: [], probeRoles: [], runtimeAttempted: false };
    scenario.abiDiagnostics.push(coverage);
    for (const role of ['framework', 'vendor']) {
      try {
        const binary = `/${role === 'framework' ? 'system' : 'vendor'}/bin/vayu-rom-namespace-probe`;
        const selection = selectLdConfig({ binary, arch: abi.arch, vndkVersion: scenario.properties['ro.vndk.version'],
          vndkLite: ['1', 'true', 'y', 'yes', 'on'].includes(scenario.properties['ro.vndk.lite']) }, name => Boolean(tree.file(name)));
        const config = parsed.get(selection.path), section = config && selectLdSection(config, binary, name => tree.directory(name));
        if (!section) throw new Error('No actual config section for diagnostic binary');
        scenario.selections.push({ abi: abi.abi, role, ...selection, section });
        const model = canonicalModel(config, section, abi.directory, scenario.properties['ro.vndk.version'], tree);
        scenario.models.push({ abi: abi.abi, role, model });
        const resolveFile = name => { const file = tree.file(name); if (file) stagePaths.add(name); return file?.logical ?? null; };
        const { required: closure, startup } = probeNamespaceClosures({ section: model, abi: abi.abi, inspect, resolveFile });
        fullClosures.push({ scenario: scenario.id, abi: abi.abi, role, scope: 'required-probe-roots', closure },
          { scenario: scenario.id, abi: abi.abi, role, scope: 'libc-optional-startup', ...startup });
        scenario.closures.push({ abi: abi.abi, role, scope: 'required-probe-roots', ...closureSummary(closure) });
        scenario.findings.push({ kind: 'libc-optional-startup', abi: abi.abi, role, caller: startup.caller,
          sourceReference: NETD_STARTUP_REFERENCE.revision, requiredByLibc: false, requiredForRepresentativeFixture: true,
          callerResolutionBlocker: startup.callerResolutionBlocker,
          callerClosure: startup.closure ? closureSummary(startup.closure) : null,
          executableDefaultRequest: closureSummary(startup.executableRequest),
          executableDefaultRequestIsStartupContext: startup.caller?.namespace === 'default',
          modeledWithFreshCallerNamespace: true, arbitraryLoadedStateModeled: false });
        // Each direct root gets a fresh closure. A reachable donor substitute is
        // also reported separately from the relocated provider's identity.
        if (role === 'framework') for (const name of ['sphal', 'vndk']) {
          if (!model.namespaces[name]) throw new Error(`Framework namespace missing: ${name}`);
          let gaps = 0, misses = 0, selected = 0; const examples = [], selectionExamples = [];
          const roots = providers.filter(item => item.abi === abi.abi);
          for (const item of roots) {
            const c = namespaceClosure({ section: model, abi: abi.abi, roots: [{ name: item.soname }], initialNamespace: name, inspect, resolveFile });
            gaps += c.missing.length; if (c.missing.length) misses++;
            const actual = c.nodes.find(node => node.soname === item.soname)?.path ?? null;
            if (actual === relocatedPath(item.path)) selected++;
            else if (selectionExamples.length < 8) selectionExamples.push({ root: item.path, expected: relocatedPath(item.path), selected: actual });
            if (c.missing.length && examples.length < 8) examples.push({ root: item.path, missing: c.missing.slice(0, 2) });
            fullClosures.push({ scenario: scenario.id, abi: abi.abi, role, namespace: name, root: item.path, closure: c });
          }
          scenario.findings.push({ kind: 'framework-direct-routing-gaps', abi: abi.abi, namespace: name, roots: roots.length,
            rootsWithGaps: misses, missingEdges: gaps, examples, rootsSelectingRelocatedProvider: selected,
            providerSelectionMismatches: roots.length - selected, selectionExamples,
            status: gaps ? 'blocked-direct-root-closure' : 'direct-root-closure-complete-identity-separate', relocatedPrivateProvidersNotUnioned: true });
        }
        scenario.findings.push({ kind: 'canonical-search-vs-literal-permitted', abi: abi.abi, role,
          namespaces: Object.values(model.namespaces).map(ns => ({ name: ns.name, isolated: ns.isolated, declaredSearch: ns.declaredSearch,
            canonicalSearch: ns.search, literalPermitted: ns.permitted,
            legacyCxxAccessible: namespaceAccessible(ns, `/system/${abi.directory}/${privateName}/libc++.so`),
            canonicalCxxAccessible: namespaceAccessible(ns, `/system_ext/${abi.directory}/${privateName}/libc++.so`) })), artOrHardwareValidated: false });
        coverage.rolesAnalyzed.push(role);
        if (closure.missing.length) throw new Error(`Probe transitive closure gaps: ${scenario.id}/${abi.abi}/${role}`);
        if (!startup.closure || startup.closure.missing.length) throw new Error(`Optional libc startup fixture incomplete: ${scenario.id}/${abi.abi}/${role}`);
        const provider = name => closure.nodes.find(item => item.soname === name)?.path;
        const historical = historicalExpectation(baseline, abi.abi, role);
        expectations[role] = { config: selection.path, cxx: provider('libc++.so'), log: provider('liblog.so'),
          bridge: provider('libc++.so')?.startsWith('/system_ext/') === true, bionic: startup.caller.path,
          netd: startup.closure.nodes.find(item => item.soname === 'libnetd_client.so')?.path };
        if (!expectations[role].netd) throw new Error('Modeled startup provider identity missing');
        scenario.findings.push({ kind: 'historical-vs-relocated-expectation', abi: abi.abi, role, historical: historical.before,
          expectedCanonicalFromHistorical: historical.after, actualModeled: expectations[role], sameAfterCanonicalChange:
            expectations[role].cxx === historical.after.cxx && expectations[role].log === historical.after.log });
        coverage.probeRoles.push(role);
      } catch (error) { delete expectations[role]; blocked(abi, role, 'analysis', error); }
    }
    if (!coverage.probeRoles.length) continue;
    try {
      coverage.runtimeAttempted = true;
      await prepareAndRun(abi, expectations);
    } catch (error) { blocked(abi, null, 'fixture', error); }
  }
  if (scenario.runtimeBlockers.length) scenario.runtimeBlocker = scenario.runtimeBlockers.map(item => `${item.abi}/${item.role ?? 'fixture'}: ${item.message}`).join('; ');
  const baselineResults = scenario.runtimeResults.filter(item => item.mode === 'baseline');
  const controls = scenario.runtimeResults.filter(item => item.mode !== 'baseline');
  const expectedControls = scenario.selections.filter(item => item.role === 'vendor').reduce((n, item) => n + (item.path === '/system/etc/ld.config.30.txt' ? 5 : 1), 0);
  scenario.fixtureDiagnosticsPassed = !scenario.runtimeBlockers.length && baselineResults.length === 4 && baselineResults.every(item => item.passed)
    && controls.length === expectedControls && controls.every(item => item.passed);
}

export function fixturePassed(run, scenario, expectation, role) {
  const evidence = executionEvidence(run.stdout ?? '', run.stderr ?? '', { properties: run.properties ?? scenario.properties,
    expectedConfig: expectation.config, bootAssumption: scenario.bootAssumption });
  const output = run.stdout ?? '';
  const providerPathsObserved = ['cxx', 'log'].every(label => output.includes(`ROM_NAMESPACE_PROVIDER ${label} ${expectation[label]}\n`));
  const bridgeObserved = !expectation.bridge || output.includes('ROM_NAMESPACE_TRANSITIVE unwind-bridge-already-loaded\n');
  const donorBionicObserved = Boolean(expectation.bionic) && output.includes(`ROM_NAMESPACE_PROVIDER shared-bionic ${expectation.bionic}\n`);
  const startupAutoLoadObserved = Boolean(expectation.netd) && output.includes(`ROM_NAMESPACE_LOADED ${expectation.netd}\n`);
  return { ...evidence, providerPathsObserved, bridgeObserved, donorBionicObserved, startupAutoLoadObserved,
    passed: run.status === 0 && !run.error && !run.signal && evidence.propertyObserved
    && evidence.selectedConfigRead && evidence.bootFixtureAssertionPassed && !evidence.fallbackWarning
    && evidence.providerAssertionsPassed && evidence.namespaceDenialObserved && providerPathsObserved && bridgeObserved && donorBionicObserved && startupAutoLoadObserved
    && (role !== 'framework' || (run.stdout ?? '').includes('ROM_NAMESPACE_DENIAL private-cxx namespace-accessibility\n')) };
}

// Mutation paths are canonical and confined to the runner-owned staged copy.
// No host copy/write can traverse the two absolute Android runtime aliases.
export function mutationPath(root, logical) {
  realDirectory(root);
  if (logical === '/' || !logical.startsWith('/') || path.posix.normalize(logical) !== logical || logical.includes('\0')) throw new Error('Unsafe staged mutation path');
  let current = root;
  for (const part of logical.slice(1).split('/')) {
    current = path.join(current, part);
    if (fs.lstatSync(current, { throwIfNoEntry: false })?.isSymbolicLink()) throw new Error('Host mutation cannot follow an Android symlink');
  }
  return current;
}

function compileProbe(work, abi, host) {
  const probe = path.join(work, `${abi.directory}-probe`), marker = path.join(work, `${abi.directory}-marker.so`);
  const compiler = toolPath(host, 'clang++');
  const options = ['-target', abi.target, '-fno-exceptions', '-fno-rtti', '-nostdlib++', '-unwindlib=none'];
  execFileSync(compiler, [...options, '-fPIE', '-pie', path.join(project, 'tests/rom-namespace-probe.cpp'), '-ldl', '-Wl,-z,now', '-o', probe]);
  execFileSync(compiler, [...options, '-nostdlib', '-fno-stack-protector', '-shared', '-fPIC', path.join(project, 'tests/rom-namespace-marker.cpp'), '-Wl,-soname,libvayu_namespace_marker.so', '-o', marker]);
  return { probe, marker };
}

function executeFixture(root, abi, role, mode, scenario, expectation, host, properties = scenario.properties) {
  const command = probeCommand({ root, abi, role, scenario, expectation, properties, hostTools: host.tools });
  const run = spawnSync(command.file, command.args, { encoding: 'utf8', timeout: 60000, maxBuffer: 8 * MiB, env: command.env });
  const result = fixturePassed({ ...run, properties }, scenario, expectation, role);
  const text = `${run.stdout ?? ''}\n${run.stderr ?? ''}`;
  const log = [...result.diagnostics, ...result.configReads, ...(run.stderr ?? '').split('\n')
    .filter(line => /CANNOT LINK|cannot locate symbol|not accessible|couldn't read|Operation not permitted|No such file|unshare:|chroot:/.test(line)).slice(-24),
  ...(run.error ? [run.error.message] : [])].join('\n') + '\n';
  const name = `${scenario.id}-${abi.directory}-${role}-${mode}`;
  fs.writeFileSync(path.join(reports, `${name}.txt`), log);
  const trace = saveEvidence(`${name}-syscalls.txt`, text);
  return { abi: abi.abi, role, mode, hypothetical: true, ...result, exit: run.status, signal: run.signal,
    error: run.error?.message ?? null, expected: expectation, properties, bootAssumption: scenario.bootAssumption,
    propertyAreaIsFixture: true, stockPropertyAreaVerified: false, trace,
    hostExecution: { unshare: command.file, chroot: toolPath(host, 'chroot'), environment: command.env } };
}

async function stageAndRun({ tree, inspect, stagePaths, configurations, scenario, abi, host, runtime, work, build, expectations }) {
  const root = path.join(work, `${scenario.id}-${abi.directory}-root`);
  fs.mkdirSync(root, { mode: 0o755 });
  const staged = new Set(), links = new Map();
  for (const filename of stagePaths) if (inspect(filename)?.abi === abi.abi && !filename.includes('/bin/')) stageFile(tree, root, filename, staged, links);
  for (const filename of configurations) stageFile(tree, root, filename, staged, links);
  stageFile(tree, root, `/system/bin/${abi.linker}`, staged, links);
  for (const record of scenario.models.filter(item => item.abi === abi.abi)) for (const ns of Object.values(record.model.namespaces)) {
    for (const directory of [...ns.declaredSearch, ...ns.permitted]) {
      const resolved = tree.resolve(directory);
      if (!resolved?.stat.isDirectory()) continue;
      fs.mkdirSync(path.join(root, resolved.logical), { recursive: true });
      for (const link of resolved.symlinks) links.set(link.path, link.target);
    }
  }
  for (const directory of ['system/bin', 'vendor/bin', 'system_ext', 'product', 'odm', 'audit-outside', 'dev', 'proc']) fs.mkdirSync(path.join(root, directory), { recursive: true });
  for (const role of ['system', 'vendor']) { const target = path.join(root, role, 'bin/vayu-rom-namespace-probe'); fs.copyFileSync(build.probe, target); fs.chmodSync(target, 0o755); }
  fs.copyFileSync(build.marker, path.join(root, 'audit-outside/libvayu_namespace_marker.so'));
  fs.chmodSync(path.join(root, 'audit-outside/libvayu_namespace_marker.so'), 0o644);
  fs.copyFileSync(toolPath(host, abi.qemu), path.join(root, 'audit-qemu')); fs.chmodSync(path.join(root, 'audit-qemu'), 0o755);
  finishStagedSymlinks(root, links);
  const props = mutationPath(root, '/dev/__properties__'), config = mutationPath(root, '/system/etc/ld.config.30.txt');
  const privateCxx = mutationPath(root, `/system_ext/${abi.directory}/${privateName}/libc++.so`);
  const setProperties = properties => { fs.writeFileSync(props, propertyArea(fixtureProperties({ ...scenario, properties }))); fs.chmodSync(props, 0o444); };
  setProperties(scenario.properties);
  const baseline = ['framework', 'vendor'].filter(role => expectations[role]).map(role => executeFixture(root, abi, role, 'baseline', scenario, expectations[role], host));
  scenario.runtimeResults.push(...baseline);
  const bytes = fs.readFileSync(config);
  if (expectations.vendor?.config === '/system/etc/ld.config.30.txt' && expectations.vendor.bridge) {
    const patched = fs.readFileSync(privateCxx);
    const control = (mode, mutate, restore, properties = scenario.properties) => {
      let result;
      try { mutate(); result = executeFixture(root, abi, 'vendor', mode, scenario, expectations.vendor, host, properties); }
      finally { restore(); }
      const log = fs.readFileSync(path.join(reports, `${scenario.id}-${abi.directory}-vendor-${mode}.txt`), 'utf8');
      result.passed = negativeExecutionPassed(result, baseline, log);
      scenario.runtimeResults.push(result);
    };
    control('config-path-drift', () => fs.writeFileSync(config, bytes.toString().replaceAll(privateName, 'vayu-missing-runtime')), () => fs.writeFileSync(config, bytes));
    const wrong = bytes.toString().replace(/^(dir\.)vendor(\s*=\s*\/vendor\/bin\/?\s*)$/m, '$1system$2');
    if (wrong === bytes.toString()) throw new Error('Exact vendor section negative control unavailable');
    control('section-drift', () => fs.writeFileSync(config, wrong), () => fs.writeFileSync(config, bytes));
    const v29 = { ...scenario.properties, 'ro.vndk.version': '29' };
    control('vndk29-property', () => setProperties(v29), () => setProperties(scenario.properties), v29);
    control('config-missing', () => fs.renameSync(config, `${config}.held`), () => fs.renameSync(`${config}.held`, config));
    const stock = runtime.files.find(item => item.path === `vndk30/${abi.directory}/libc++.so`);
    if (!stock || !/^[a-f0-9]{64}$/.test(stock.sha256)) throw new Error('Verified stock C++ control missing');
    const stockPath = confinedInput(runtimeRoot, stock.path);
    if (await fileHash(stockPath) !== stock.sha256) throw new Error('Stock C++ control changed');
    control('stock-cxx', () => fs.copyFileSync(stockPath, privateCxx), () => fs.writeFileSync(privateCxx, patched));
    if (sha(fs.readFileSync(privateCxx)) !== sha(patched)) throw new Error('Private C++ mutation not restored');
  } else if (expectations.vendor && expectations.vendor.config !== '/system/etc/ld.config.30.txt') {
    let result;
    try { fs.writeFileSync(config, bytes.toString().replaceAll(privateName, 'vayu-unused-runtime')); result = executeFixture(root, abi, 'vendor', 'unused-config30-canary', scenario, expectations.vendor, host); }
    finally { fs.writeFileSync(config, bytes); }
    result.passed &&= baseline.every(item => item.passed) && !result.configReads.some(line => line.includes('"/system/etc/ld.config.30.txt"'));
    scenario.runtimeResults.push(result);
  }
  if (sha(fs.readFileSync(config)) !== sha(bytes)) throw new Error('Config mutation not restored');
  scenario.runtimeFixtures.push({ abi: abi.abi, stagedFiles: staged.size, qemuSha256: await fileHash(toolPath(host, abi.qemu)),
    probeSha256: await fileHash(build.probe), linkerSha256: await fileHash(tree.file(`/system/bin/${abi.linker}`).physical),
    propertyAreaSha256: await fileHash(props), propertyAreaIsFixture: true, values: fixtureProperties(scenario),
    isolationRequested: { uid: 65534, gid: 65534, privateMountNamespace: true, networkNamespace: true, pidNamespace: true,
      privateProc: true, deviceNodes: 0, initExecuted: false, ldConfigOverrideUsed: false, ldLibraryPathUsed: false } });
  fs.rmSync(root, { recursive: true });
}

export function initialRelocatedReport(env) {
  return { schema: 1, run: env.GITHUB_RUN_ID, commit: env.GITHUB_SHA, ...CLOSED_GATES,
    pins: RELOCATED_PINS, netdStartupReference: NETD_STARTUP_REFERENCE, status: 'started', scenarios: [], limitedRelocatedSubsetDiagnosticsCompleted: false,
    sourceWorkflowProvenance: { allocation: { run: RELOCATED_PINS.allocationRun, commit: RELOCATED_PINS.allocationCommit, conclusion: 'success' },
      relocation: { run: ALLOCATION_PINS.relocation.run, commit: RELOCATED_PINS.relocationCommit, conclusion: 'success' },
      system: { run: '48008314146', commit: RELOCATED_PINS.systemCommit, conclusion: 'success' },
      vendor: { run: RELOCATED_PINS.vendorRun, commit: RELOCATED_PINS.vendorCommit, conclusion: 'success' },
      priorNamespace: { run: RELOCATED_PINS.baselineRun, commit: RELOCATED_PINS.baselineCommit, conclusion: 'failure', expected: true } },
    historicalResult: { run: RELOCATED_PINS.baselineRun, conclusion: 'failure', hypotheticalFixtureDiagnosticsPassed: true,
      actualSku: 'unknown', historicalFailurePreserved: true, originalSystemAuditRepeated: false },
    scope: 'read-only five-image projection; staged Q linker libc++/logging/unwind subset only; no ART, HAL, driver or init execution' };
}

async function main() {
  requireRelocatedRunner(process.env, process.platform, process.arch, process.getuid?.()); // Before any writes, host tool, image, mount or compiler.
  fs.mkdirSync(reports, { recursive: true }); fs.mkdirSync(evidenceRoot, { recursive: true });
  const report = initialRelocatedReport(process.env);
  const specs = inputSpecs(), mounted = [], images = {}, sourceFiles = new Map();
  let host, work, runtime, failure, auditInputsStarted = false;
  const save = () => fs.writeFileSync(path.join(reports, 'relocated-namespace-audit.json'), JSON.stringify(report, null, 2));
  try {
    host = await hostPrerequisites(); report.hostPrerequisites = host;
    if (process.argv[2] === '--host-prerequisites-only') {
      if (!host.ready) throw new Error(`Host prerequisites blocked: ${host.blockers.map(item => `${item.tool}: ${item.message}`).join('; ')}`);
      report.status = 'host-prerequisites-only-no-images-or-probes'; return;
    }
    if (!host.ready) throw new Error(`Host prerequisites blocked: ${host.blockers.map(item => `${item.tool}: ${item.message}`).join('; ')}`);
    for (const [member, expected] of Object.entries({ 'scripts/rom-namespace-audit.mjs': RELOCATED_PINS.helperSha256,
      'tests/rom-namespace-probe.cpp': RELOCATED_PINS.probeSha256, 'tests/rom-namespace-marker.cpp': RELOCATED_PINS.markerSha256 })) {
      if (await fileHash(confinedInput(project, member)) !== expected) throw new Error(`Frozen helper/probe source changed: ${member}`);
    }
    if (process.argv[2]) throw new Error('Unknown relocated namespace audit option');
    auditInputsStarted = true;
    const loaded = {};
    for (const [member, expected] of Object.entries(specs)) {
      const filename = confinedInput(inputRoot, member); sourceFiles.set(member, filename);
      if (await fileHash(filename) !== expected) throw new Error(`Pinned source hash differs: ${member}`);
      if (member.endsWith('.json')) { if (fs.statSync(filename).size > 2 * MiB) throw new Error('Oversized small report'); loaded[member] = fs.readFileSync(filename); }
    }
    const sources = decodeSourceReports(loaded);
    const providers = sources.system.changes;
    report.inputContract = { run: sources.contract.run, sha256: RELOCATED_PINS.contractSha256, inputBytes: sources.contract.images.reduce((n, item) => n + item.bytes, 0),
      numericAllocationBytes: sources.contract.allocation.logicalPartitionBytes, optionSelected: false, liblpGeometryValidated: false,
      upstreamElevenInputsUnchanged: true, currentAuditInputCount: Object.keys(specs).length, vendor: 'combined graphics/media/fstab from 48009325230' };
    for (const [name, pin] of Object.entries(ALLOCATION_PINS.images)) {
      images[name] = sourceFiles.get(`components/${name}.img`);
      if (fs.statSync(images[name]).size !== pin.bytes) throw new Error(`Image size differs: ${name}`);
    }
    if (await fileHash(confinedInput(project, 'roms.json')) !== '499ad8e367f2a6f099c7e0dbc2dce1c8fa7b95e5045c652e95d7dc338ad3c863') throw new Error('Selected ROM source manifest changed');
    runtime = await verifiedControlInputs(); // Stock unpatched C++ negative controls only, never a positive provider fallback.
    report.stockControlCache = { manifestSha256: await fileHash(confinedInput(runtimeRoot, 'manifest.json')), verifiedFiles: runtime.files.length, positiveProviderSource: false };
    const temp = fs.realpathSync(process.env.RUNNER_TEMP);
    if (temp !== process.env.RUNNER_TEMP || !fs.lstatSync(temp).isDirectory()) throw new Error('RUNNER_TEMP must be a real directory');
    work = fs.mkdtempSync(path.join(temp, 'vayu-relocated-namespace-')); fs.chmodSync(work, 0o755);
    const views = {};
    for (const [name, filename] of Object.entries(images)) {
      const target = path.join(work, `view-${name}`); fs.mkdirSync(target);
      mounted.push(target);
      execFileSync(toolPath(host, 'mount'), ['-t', 'ext4', '-o', 'ro,noload,loop,nosuid,nodev,noexec', filename, target]); views[name] = target;
    }
    report.views = { images: Object.keys(views), optionsRequested: ['ro', 'noload', 'loop', 'nosuid', 'nodev', 'noexec'], logicalMountsModeled: 5,
      physicalMounts: mounted.length, mountEvidence: readOnlyMountEvidence(fs.readFileSync('/proc/self/mountinfo', 'utf8'), views, images),
      sourceProjectionOnly: true, firstStageExecuted: false };
    if (!fs.lstatSync(path.join(views.system, 'system')).isDirectory()) throw new Error('Pinned system-as-root directory missing');
    for (const name of ['system_ext', 'product', 'vendor', 'odm']) if (!fs.lstatSync(path.join(views.system, name)).isDirectory()) throw new Error(`Real logical mountpoint missing: ${name}`);
    const projections = { '/': views.system, '/system': path.join(views.system, 'system'),
      ...Object.fromEntries(['system_ext', 'product', 'vendor', 'odm'].map(name => [`/${name}`, views[name]])) };
    const initial = new RomTree(projections);
    const apex = ['/system/apex/com.android.runtime.release', '/system/apex/com.android.runtime'].map(name => initial.resolve(name)).find(item => item?.stat.isDirectory());
    if (!apex) throw new Error('Actual flattened donor runtime APEX missing; no fallback');
    projections['/apex/com.android.runtime'] = apex.physical;
    const tree = new RomTree(projections), inspect = elfReader(tree, host), stagePaths = new Set();
    report.views.apexProjection = apex.logical;
    const aliases = abis.map(abi => `/system/${abi.directory}/${privateName}`);
    for (const alias of aliases) { const resolved = tree.resolve(alias); if (!resolved?.stat.isDirectory() || resolved.logical !== alias.replace(/^\/system\//, '/system_ext/')
      || !resolved.symlinks.some(link => link.path === alias && link.target === alias.replace(/^\/system\//, '/system_ext/'))) throw new Error('Exact relocated runtime alias missing'); }
    const lookups = [];
    for (const item of providers) {
      const file = tree.file(item.path), elf = file && inspect(file.logical);
      const evidence = compareProvider(item, { canonical: file?.logical, bytes: file?.stat.size, abi: elf?.abi, sha256: file ? await fileHash(file.physical) : null });
      if (elf.soname !== item.soname || JSON.stringify(elf.needed) !== JSON.stringify(item.needed)) throw new Error(`Provider ELF identity differs: ${item.path}`);
      lookups.push(evidence); stagePaths.add(item.path);
    }
    report.providerLookup = { checked: lookups.length, perAbi: { 'ELF32-machine40': 293, 'ELF64-machine183': 293 }, contentMismatches: 0,
      canonicalPathChanges: lookups.length, historicalBeforeFromPinnedManifest: true, beforeImageExecuted: false, evidence: saveEvidence('provider-lookups.json', lookups) };
    report.combinedVendorOverlays = [];
    for (const [filename, expected] of Object.entries(OVERLAY_HASHES)) {
      const file = tree.file(filename);
      if (!file || await fileHash(file.physical) !== expected) throw new Error(`Combined vendor overlay differs: ${filename}`);
      report.combinedVendorOverlays.push({ path: filename, sha256: expected, actualCombinedImage: true, executed: false });
    }
    const read = name => { const file = tree.file(name); if (!file) throw new Error(`Missing image file: ${name}`); return fs.readFileSync(file.physical, 'utf8'); };
    const policyText = read('/vendor/etc/selinux/plat_sepolicy_vers.txt').trim();
    const version = /^\d+\.\d+$/.test(policyText) ? Number(policyText.split('.')[0]) : null;
    const conditional = conditionalScenarios(name => readRomProperty(tree, name, 'actual-five-image-projection'), version, process.env.HYPOTHETICAL_BOOT_SKU ?? 'vayu');
    report.propertyProvenance = conditional.actual; report.propertyBranches = conditional.branches; report.scenarios = conditional.scenarios;
    if (conditional.actual.bootPropertyStates[skuName]?.state !== 'unknown') throw new Error('Candidate SKU must remain unknown in the actual replay');
    const configurations = fs.readdirSync(path.join(views.system, 'system/etc')).filter(name => /^ld\.config.*\.txt$/.test(name)).map(name => `/system/etc/${name}`);
    if (sha(read('/system/etc/ld.config.30.txt')) !== RELOCATED_PINS.configSha256) throw new Error('Installed config changed');
    const parsed = new Map(configurations.map(name => [name, parseLdConfig(read(name))]));
    if ([...parsed.values()].some(config => config.warnings.length)) throw new Error('Linker config syntax warnings');
    const fullClosures = [], builds = new Map();
    for (const scenario of report.scenarios) {
      if (!scenario.diagnosticEligible) { scenario.runtimeBlocker = 'Conditional replay incomplete; no guessed SKU file or provider fallback'; continue; }
      await diagnoseConditionalScenario({ tree, inspect, stagePaths, parsed, scenario, providers, baseline: sources.baseline,
        fullClosures, prepareAndRun: async (abi, expectations) => {
          // bionic can load libnetd_client at startup without a DT_NEEDED edge.
          for (const name of ['libc.so', 'libdl.so', 'libm.so', 'libnetd_client.so']) {
            const filename = `/system/${abi.directory}/${name}`;
            if (!tree.file(filename)) throw new Error(`Actual donor startup input missing: ${filename}`);
            stagePaths.add(filename);
          }
          for (const filename of [`/system/bin/${abi.linker}`, `/system/${abi.directory}/libc.so`]) {
            const file = tree.file(filename), prior = sources.baseline.donorRuntimeIdentities.find(item => item.requested === filename);
            if (!file || !prior || await fileHash(file.physical) !== prior.sha256) throw new Error(`Real donor startup identity differs from the pinned successful baseline: ${filename}`);
            report.donorRuntimeIdentities ??= [];
            report.donorRuntimeIdentities.push({ scenario: scenario.id, abi: abi.abi, requested: filename, canonical: file.logical,
              sha256: prior.sha256, matchesPinnedBaseline: true });
          }
          const build = builds.get(abi.abi) ?? compileProbe(work, abi, host); builds.set(abi.abi, build);
          await stageAndRun({ tree, inspect, stagePaths, configurations, scenario, abi, host, runtime, work, build, expectations });
        } });
      save();
    }
    report.closureEvidence = saveEvidence('bounded-scope-full-closures.json', fullClosures);
    report.limitedRelocatedSubsetDiagnosticsCompleted = report.scenarios.length > 0 && report.scenarios.every(item => item.diagnosticEligible && item.fixtureDiagnosticsPassed);
    if (!report.limitedRelocatedSubsetDiagnosticsCompleted) throw new Error('At least one requested conditional relocated subset or control is incomplete');
    report.status = 'conditional-relocated-subsets-passed-option-unselected-rom-unvalidated';
  } catch (error) { failure = error; report.status = 'conditional-relocated-subsets-blocked-rom-unvalidated'; report.failure = { message: error.message }; }
  finally {
    const cleanupErrors = [];
    for (const target of [...mounted].reverse()) {
      try {
        const stillMounted = fs.readFileSync('/proc/self/mountinfo', 'utf8').split('\n').some(line => line.split(' - ')[0]?.split(' ')[4] === target);
        if (stillMounted) execFileSync(toolPath(host, 'umount'), [target]);
        mounted.splice(mounted.indexOf(target), 1);
      }
      catch (error) { cleanupErrors.push(`Unmount failed: ${path.basename(target)}: ${error.message.slice(0, 300)}`); }
    }
    report.cleanup = { allImageMountsReleased: mounted.length === 0, errors: cleanupErrors };
    if (auditInputsStarted) {
      report.filesystemChecks = [];
      for (const name of Object.keys(ALLOCATION_PINS.images)) {
        let result;
        try {
          const filename = confinedInput(inputRoot, `components/${name}.img`);
          if (mounted.length) throw new Error('Retained audit mount blocks offline fsck');
          result = spawnSync(toolPath(host, 'e2fsck'), ['-f', '-n', filename], { encoding: 'utf8', timeout: 600000, maxBuffer: 8 * MiB });
          const log = saveEvidence(`${name}-readonly-fsck.txt`, `${result.stdout ?? ''}${result.stderr ?? ''}`);
          report.filesystemChecks.push({ name, passed: result.status === 0 && !result.error && !result.signal, exit: result.status, log });
        } catch (error) { report.filesystemChecks.push({ name, passed: false, blocker: error.message }); }
      }
      if (runtime) {
        try { await verifiedControlInputs(); report.stockControlCache.unchanged = await fileHash(confinedInput(runtimeRoot, 'manifest.json')) === report.stockControlCache.manifestSha256; }
        catch (error) { report.stockControlCache.unchanged = false; report.stockControlCache.error = error.message; }
      }
      const checks = [];
      // Recheck every audit input after cleanup and all read-only fsck runs, even on failure.
      for (const [member, expected] of Object.entries(specs)) {
        let actual = null;
        try { actual = await fileHash(confinedInput(inputRoot, member)); } catch {}
        checks.push({ input: member, expectedSha256: expected, sha256: actual, unchanged: actual === expected });
      }
      report.sourceIntegrity = { checkedAfterFailure: Boolean(failure || report.filesystemChecks.some(item => !item.passed) || cleanupErrors.length), files: checks,
        unchanged: checks.length === Object.keys(specs).length && checks.every(item => item.unchanged),
        upstreamAllocationElevenInputsValidated: report.inputContract?.upstreamElevenInputsUnchanged === true };
      if (!report.sourceIntegrity.unchanged || report.filesystemChecks.some(item => !item.passed) || report.stockControlCache?.unchanged === false) failure ??= new Error('Post-audit input hash or read-only filesystem checks failed');
    } else if (process.argv[2] !== '--host-prerequisites-only') {
      report.sourceIntegrity = { checkedAfterFailure: Boolean(failure), files: [], unchanged: false,
        skipped: 'Pinned audit inputs were not opened because hosted host prerequisites were blocked' };
      report.filesystemChecks = [];
    }
    if (cleanupErrors.length) failure ??= new Error('Strict audit mount cleanup failed');
    failure = finishRelocatedAudit(report, failure, { work, mounted, reportPath: path.join(reports, 'relocated-namespace-audit.json'),
      summaryPath: path.join(reports, 'summary.md'), hostPrerequisitesOnly: process.argv[2] === '--host-prerequisites-only' });
  }
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) main().catch(error => {
  // A rejected local/phone/self-hosted context must not create an error report.
  console.error(error.message); process.exitCode = 1;
});
