import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { authenticateBytes, blobId, digest, makeProjection, parseGitiles, verifySourceTree } from './first-stage-fstab-replay-sources.mjs';
import { authenticateDtReport, authenticateCandidateFstab, inventoryFixture, makeCases, encodeFixture, verifyScenarioInput, verifyNativeResult, emptyFixture } from './first-stage-fstab-replay-cases.mjs';
import { CLOSED_GATES, TEMP, WORKSPACE, requireHosted, canonicalDirectory, ReplayInputs, ReplayOutputs,
  finalizeReplay, persistReplay, cleanupPrivate } from './first-stage-fstab-replay-io.mjs';

const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const owned = 'compat/first-stage-fstab-replay';
const prefix = 'first-stage-fstab-replay-';
const MiB = 1024 ** 2;
const tools = { compiler: '/usr/bin/x86_64-linux-gnu-g++-13', readelf: '/usr/bin/x86_64-linux-gnu-readelf', packages: '/usr/bin/dpkg-query' };

function runner() {
  requireHosted(process.env, process.platform, process.arch, project, process.cwd());
  canonicalDirectory(project); canonicalDirectory(TEMP);
}
export function validateReplayProject(roms, plan) {
  const selected = { base: ['vayu', '11', 'V12.0.6.0.RJUMIXM', 'eccd7da42b35f027c314b508d4675e31'],
    donor: ['raphael', '10', 'V12.0.6.0.QFKMIXM', '07255317488e52a0962470a8e2622475'] };
  if (!Array.isArray(roms) || roms.length !== 2) throw new Error('Exact fixed Q/R source pair required');
  for (const [role, expected] of Object.entries(selected)) {
    const rows = roms.filter(r => r.role === role);
    if (rows.length !== 1 || ['device', 'android', 'version', 'md5'].some((k, i) => rows[0][k] !== expected[i])) throw new Error('Selected ROM identity differs');
  }
  if (plan.target !== 'vayu' || ['readyToPackage', 'readyToFlash', 'deviceBootTested'].some(k => plan[k] !== false)
    || plan.experimentalProfile?.selinux !== 'permissive' || plan.experimentalProfile?.dataEncryption !== 'disabled'
    || plan.deviceWriteAuthorization?.partitionWritesAuthorized !== false) throw new Error('Closed offline project gates/profile required');
}

async function boundedFetch(url, maximum) {
  const response = await fetch(url, { redirect: 'error', signal: AbortSignal.timeout(20000) });
  if (!response.ok || !response.body) throw new Error(`Pinned source request failed: ${response.status}`);
  const chunks = []; let length = 0;
  for await (const chunk of response.body) {
    length += chunk.length;
    if (length > maximum) throw new Error('Pinned source response budget exhausted');
    chunks.push(chunk);
  }
  return Buffer.concat(chunks, length);
}

function host(command, args, work, input) {
  runner(); // No local native build/ELF/execution entry point or override exists.
  if (![...Object.values(tools), path.join(work, 'replay-skip-enabled'), path.join(work, 'replay-no-skip')].includes(command)) throw new Error('Unlisted host executable');
  return spawnSync(command, args, { cwd: work, input, encoding: 'utf8', timeout: command === tools.compiler ? 60000 : 15000,
    maxBuffer: 4 * MiB, env: { PATH: '/usr/bin:/bin', LC_ALL: 'C', TMPDIR: work } });
}
function requireExit(result, label) {
  if (result.error || result.signal || result.status !== 0) throw new Error(`${label}: host process failed (${result.status ?? result.signal ?? result.error?.code})`);
}
export function validateHostElf(bytes, symbols) {
  if (bytes.length < 64 || bytes.subarray(0, 4).toString('hex') !== '7f454c46'
    || bytes[4] !== 2 || bytes[5] !== 1 || bytes.readUInt16LE(18) !== 62
    || ![2, 3].includes(bytes.readUInt16LE(16))) throw new Error('Host x86_64 ELF required');
  const forbidden = /^(?:mount|umount|umount2|reboot|execv|execve|execvp|ioctl|open|open64|openat|opendir|readdir|closedir|access|fopen|fopen64|readlink|stat|lstat|sysconf|security_setenforce|setcon)$/;
  const imports = [...symbols.matchAll(/\bUND\s+(\S+)/g)].map(m => m[1].split('@')[0]);
  if (!imports.length || imports.some(n => forbidden.test(n))) throw new Error('Native ELF has forbidden direct filesystem/device/Android import');
  return { bytes: bytes.length, sha256: digest(bytes), class: 'ELF64', machine: 'x86_64',
    directForbiddenImports: [], imports: [...new Set(imports)].sort(),
    syscallImportScope: 'prctl installs mandatory allowlist; syscall is used only by blocked ordinary-open negative control',
    androidBinary: false };
}

export async function authenticateReplayInputs(inputs, pins) {
  const filename = path.join(project, 'first-stage-fstab-replay-input/report', pins.report.file);
  const bytes = inputs.read(filename);
  const dtReport = authenticateDtReport(bytes, pins.report);
  const candidate = authenticateCandidateFstab(inputs.read(path.join(project, owned, 'candidate-fstab.qcom'), 65536), pins.candidate);
  return { dtReport, candidate };
}

export async function main() {
  runner(); // Before pins, output directories, restored evidence, source requests or native tools.
  const command = process.argv[2];
  if (process.argv.length > 3 || command && !['preflight', 'authenticate-report'].includes(command)) throw new Error('Only audit, preflight or authenticate-report is supported');
  if (command) {
    const inputs = new ReplayInputs(); let failure;
    try {
      const pins = JSON.parse(inputs.read(path.join(project, owned, 'pins.json')));
      validateReplayProject(JSON.parse(inputs.read(path.join(project, 'roms.json'))), JSON.parse(inputs.read(path.join(project, 'port-plan.json'))));
      authenticateCandidateFstab(inputs.read(path.join(project, owned, 'candidate-fstab.qcom'), 65536), pins.candidate);
      if (command === 'authenticate-report') await authenticateReplayInputs(inputs, pins);
    } catch (error) { failure = error; }
    const integrity = inputs.rehash();
    if (integrity.some(r => !r.unchanged)) throw new Error('Preflight/authentication input rehash failed');
    if (failure) throw failure;
    return;
  }

  const reportDir = path.join(project, 'first-stage-fstab-replay-reports');
  const evidenceDir = path.join(project, 'first-stage-fstab-replay-evidence');
  const inputs = new ReplayInputs(), outputs = new ReplayOutputs(), failures = [];
  const report = { schema: 1, run: process.env.GITHUB_RUN_ID, attempt: process.env.GITHUB_RUN_ATTEMPT,
    commit: process.env.GITHUB_SHA, scope: 'Native pinned AOSP fstab/parser selection and full authenticated candidate file with explicit host memory fixtures only',
    ...CLOSED_GATES, nativeReplayCompleted: false, sourceFunctionsExecuted: false, nativeSourceReplayImplemented: true,
    sources: [], projections: [], evidence: [], controls: [], scenarios: [],
    remainingObligations: [
      'Actual bootloader-selected/mutated DT, overlay composition, cmdline/properties and force-normal-boot branch unknown',
      'No Xiaomi native binary equivalence or actual fstab/default/skip variant selection',
      'Legacy six-row reconstructions are controls only; complete candidate bytes do not prove actual Xiaomi file/DT selection',
      'No first-stage mount loop, root switch, AVB/liblp/devices, DSU or percent-zram provider replay',
      'Post-root-switch skip visibility is hypothetical; parser NO_SKIP_MOUNT variants do not establish init mount-loop linkability',
      'R-first/Q-next /apex creation gap and absent Q MountMissingSystemPartitions fallback remain independent',
      'All four init proof obligations, Binder, SELinux discovery/neverallow 5350/16/8, full VINTF/framework, ROM and boot remain unresolved',
    ] };
  let work, reportDirectoryOwned = false, cleanupPassed = true, evidenceBytes = 0;
  const evidence = (name, bytes, maximum = MiB) => {
    if (!/^[a-zA-Z0-9_.-]+$/.test(name) || evidenceBytes + Buffer.byteLength(bytes) > 24 * MiB) throw new Error('Evidence name/aggregate budget');
    const filename = path.join(evidenceDir, name);
    outputs.write(filename, bytes, maximum);
    const measured = inputs.read(filename, maximum);
    const pin = { file: name, bytes: measured.length, sha256: digest(measured) };
    evidenceBytes += measured.length; report.evidence.push(pin);
    return pin;
  };
  const writeWork = (relative, bytes) => {
    const filename = path.join(work, relative);
    outputs.write(filename, bytes, 2 * MiB);
    const persisted = inputs.read(filename, 2 * MiB);
    if (!persisted.equals(Buffer.from(bytes))) throw new Error('Persisted provider/projection/fixture bytes differ');
    return filename;
  };
  try {
    fs.mkdirSync(reportDir, { mode: 0o700 }); reportDirectoryOwned = true;
    fs.mkdirSync(evidenceDir, { mode: 0o700 });
    const loaded = {};
    const required = ['roms.json', 'port-plan.json', `${owned}/pins.json`, `${owned}/candidate-fstab.qcom`, `${owned}/backend.h`, `${owned}/harness.cpp`,
      'scripts/first-stage-fstab-replay.mjs', 'scripts/first-stage-fstab-replay-cases.mjs',
      'scripts/first-stage-fstab-replay-sources.mjs', 'scripts/first-stage-fstab-replay-io.mjs',
      'tests/first-stage-fstab-replay.test.mjs', '.github/workflows/first-stage-fstab-replay.yml'];
    for (const file of required) {
      try { loaded[file] = inputs.read(path.join(project, file)); } catch (error) { failures.push(error); }
    }
    if (failures.length) throw new Error('Required owned/project input baseline failed');
    const pins = JSON.parse(loaded[`${owned}/pins.json`]);
    validateReplayProject(JSON.parse(loaded['roms.json']), JSON.parse(loaded['port-plan.json']));
    const { dtReport, candidate } = await authenticateReplayInputs(inputs, pins);
    report.inputDtReport = pins.report;
    report.inputCandidateFstab = candidate.binding;
    evidence('candidate-fstab.qcom', Buffer.from(candidate.text, 'latin1'), 65536);
    if (process.env.FIRST_STAGE_FSTAB_REPLAY_AUTH !== 'success'
      || process.env.FIRST_STAGE_FSTAB_REPLAY_TESTS !== 'success'
      || process.env.FIRST_STAGE_FSTAB_REPLAY_TOOLS !== 'success'
      || process.env.FIRST_STAGE_FSTAB_REPLAY_EVIDENCE !== 'success') throw new Error('Workflow prerequisites failed; native replay not started');
    // No ROM/archive cache, image, raw DT or native inventory is needed on this device.
    // Only after authenticating the complete small report do we read the runner artifact.
    const bound = [];
    for (const tree of dtReport.trees.filter(t => /^boot-dtb-[0-4]$/.test(t.id))) {
      try {
        if (tree.inventory.file !== `${tree.id}.json` || tree.inventory.bytes > 2 * MiB) throw new Error('Unreviewed inventory filename/budget');
        const bytes = inputs.read(path.join(project, 'first-stage-fstab-replay-input/evidence', tree.inventory.file), 2 * MiB);
        const containers = dtReport.containers.filter(c => c.name === 'boot-dtb');
        const rows = containers.length === 1 ? containers[0].trees.filter(t => t.index === Number(tree.id.slice(-1))) : [];
        if (rows.length !== 1) throw new Error('Ambiguous DT container identity');
        bound.push(inventoryFixture(bytes, tree, rows[0]));
      } catch (error) { failures.push(error); }
    }
    if (failures.length || bound.length !== 5) throw new Error('All five authenticated boot inventory fixtures required');
    evidence('inventory-bindings.json', JSON.stringify(bound.map(b => b.binding), null, 2));

    const sources = {};
    for (const repository of pins.sourceRepositories) {
      const trees = {};
      const commitBytes = await boundedFetch(`${repository.url}/+/${repository.commit}?format=JSON`, MiB);
      evidence(`${repository.id}-commit.json`, commitBytes);
      for (const tree of repository.trees) {
        const bytes = await boundedFetch(`${repository.url}/+/${repository.commit}/${tree.path}${tree.path ? '/' : ''}?format=JSON`, MiB);
        evidence(`${repository.id}-tree-${tree.path.replaceAll('/', '__') || 'root'}.json`, bytes);
        trees[tree.path] = parseGitiles(bytes);
      }
      verifySourceTree(repository, parseGitiles(commitBytes), trees, pins.sources.filter(s => s.repository === repository.id));
      for (const pin of pins.sources.filter(s => s.repository === repository.id)) {
        const response = await boundedFetch(`${repository.url}/+/${repository.commit}/${pin.member}?format=TEXT`, 2 * MiB);
        const encoded = response.toString('ascii').trim();
        if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(encoded)) throw new Error('Malformed Gitiles source base64');
        const bytes = Buffer.from(encoded, 'base64');
        evidence(`source-${pin.id}.txt`, bytes);
        authenticateBytes(bytes, pin, pin.id);
        if (blobId(bytes) !== pin.blob) throw new Error('Source blob identity differs');
        if (['fstab', 'config', 'mount'].includes(pin.id)) {
          const historicalId = { fstab: 'r-fstab', config: 'r-config', mount: 'r-mount' }[pin.id];
          const row = dtReport.sources.filter(s => s.id === historicalId);
          if (row.length !== 1 || row[0].sha256 !== pin.sha256 || row[0].revision !== repository.commit) throw new Error('Replay source differs from authenticated DT source identity');
        }
        sources[pin.id] = bytes;
        report.sources.push({ ...pin, commit: repository.commit, tree: repository.tree });
      }
    }
    const projection = makeProjection(sources, pins);
    report.projections = projection.observations;
    report.projectionSha256 = projection.sha256;
    evidence('projected-source.inc', projection.text);
    const cases = makeCases(dtReport, bound, candidate);
    evidence('scenarios.json', JSON.stringify(cases, null, 2), 2 * MiB);

    work = fs.mkdtempSync(path.join(TEMP, prefix)); canonicalDirectory(work);
    for (const dir of ['include', 'include/android-base', 'include/fstab', 'include/libgsi']) fs.mkdirSync(path.join(work, dir), { mode: 0o700 });
    const providers = { 'fstab-h': 'fstab/fstab.h', 'strings-h': 'android-base/strings.h',
      'printf-h': 'android-base/stringprintf.h', 'parseint-h': 'android-base/parseint.h',
      'properties-h': 'android-base/properties.h', 'gsi-h': 'libgsi/libgsi.h' };
    for (const [id, filename] of Object.entries(providers)) writeWork('include/' + filename, sources[id]);
    writeWork('backend.h', loaded[`${owned}/backend.h`]);
    writeWork('harness.cpp', loaded[`${owned}/harness.cpp`]);
    writeWork('projected.inc', projection.text);
    writeWork('strings.cpp', sources.strings); writeWork('stringprintf.cpp', sources.printf);
    report.tools = {};
    for (const [kind, filename] of Object.entries(tools)) {
      try { const bytes = inputs.read(filename, 64 * MiB); report.tools[kind] = { path: filename, bytes: bytes.length, sha256: digest(bytes) }; }
      catch (error) { failures.push(error); }
    }
    if (failures.length) throw new Error('Required ordinary host package tools unavailable');
    const packages = host(tools.packages, ['-W', '-f=${binary:Package}\t${Version}\t${Architecture}\t${Status}\n',
      'g++-13', 'gcc-13', 'binutils', 'libc6', 'libc6-dev', 'libstdc++6', 'libstdc++-13-dev'], work);
    evidence('host-packages.log', packages.stdout + packages.stderr); requireExit(packages, 'package identity');
    if (packages.stdout.trim().split('\n').some(r => !r.endsWith('\tamd64\tinstall ok installed'))) throw new Error('Installed amd64 toolchain package identity required');
    report.tools.packagesMeasured = true;

    for (const noSkip of [false, true]) {
      const variant = noSkip ? 'no-skip' : 'skip-enabled';
      const executable = path.join(work, `replay-${variant}`);
      const args = ['-std=c++17', '-O1', '-g0', '-pipe', '-Wall', '-Wextra', '-Werror=return-type',
        '-finstrument-functions', '-finstrument-functions-exclude-file-list=/usr/include', '-fno-omit-frame-pointer',
        '-fstack-protector-strong', '-Wl,-z,relro,-z,now', '-I', path.join(work, 'include'),
        ...(noSkip ? ['-DNO_SKIP_MOUNT'] : []), path.join(work, 'harness.cpp'), path.join(work, 'strings.cpp'),
        path.join(work, 'stringprintf.cpp'), '-o', executable];
      const build = host(tools.compiler, args, work);
      evidence(`build-${variant}.log`, JSON.stringify({ command: tools.compiler, args, status: build.status,
        signal: build.signal, error: build.error?.message, stdout: build.stdout, stderr: build.stderr }, null, 2));
      requireExit(build, 'native compile/link');
      const elf = inputs.read(executable, 16 * MiB);
      const symbols = host(tools.readelf, ['--wide', '--symbols', executable], work);
      evidence(`symbols-${variant}.log`, symbols.stdout + symbols.stderr, 4 * MiB); requireExit(symbols, 'native symbol inspection');
      const metadata = validateHostElf(elf, symbols.stdout);
      const dynamic = host(tools.readelf, ['--wide', '--dynamic', '--file-header', executable], work);
      evidence(`elf-${variant}.log`, dynamic.stdout + dynamic.stderr); requireExit(dynamic, 'native ELF inspection');
      evidence(`elf-${variant}.json`, JSON.stringify(metadata, null, 2));
      const negative = host(executable, ['--blocked-open-control'], work, encodeFixture(emptyFixture()));
      evidence(`sandbox-negative-${variant}.json`, JSON.stringify({ status: negative.status, signal: negative.signal,
        stdout: negative.stdout, stderr: negative.stderr, error: negative.error?.message }, null, 2));
      if (negative.error || negative.status !== null || negative.signal !== 'SIGSYS') throw new Error('Host filesystem syscall sandbox negative did not reject before open');
      for (const scenario of cases) {
        const encoded = verifyScenarioInput(scenario);
        const filename = writeWork(`${scenario.id}-${variant}.fixture`, encoded);
        const nativeInput = verifyScenarioInput(scenario, inputs.read(filename, 262144));
        const result = host(executable, [], work, nativeInput);
        evidence(`native-${scenario.id}-${variant}.json`, JSON.stringify({ status: result.status, signal: result.signal,
          stdout: result.stdout, stderr: result.stderr, error: result.error?.message }, null, 2));
        requireExit(result, `${scenario.id} native replay`);
        report.sourceFunctionsExecuted = true;
        const observed = JSON.parse(result.stdout);
        report.controls.push(verifyNativeResult(observed, scenario, noSkip));
        if (!noSkip && scenario.binding.tree) report.scenarios.push({ id: scenario.id, binding: scenario.binding,
          entries: observed.entries, ...(scenario.fixture.post ? { beforePost: observed.beforePost } : {}),
          calls: observed.calls, dtTextStreams: observed.dtTextStreams });
      }
      // Malformed/ambiguous protocols must fail before fs_mgr parser/selection entry points.
      for (const [id, bad] of [['duplicate-mode', encodeFixture(emptyFixture()) + 'M\t656e747279\t6669727374\n'],
        ['missing-cmdline', 'M\t656e747279\t6669727374\n'], ['malformed-hex', 'M\tzz\t00\n']]) {
        const result = host(executable, [], work, bad);
        evidence(`native-negative-${id}-${variant}.json`, JSON.stringify({ status: result.status, signal: result.signal,
          stdout: result.stdout, stderr: result.stderr, error: result.error?.message }, null, 2));
        if (result.error || result.signal || result.status !== 2 || result.stdout || !result.stderr.includes('fstab replay rejected:')) throw new Error('Native malformed fixture control failed');
      }
    }
    report.nativeReplayCompleted = true;
  } catch (error) { failures.push(error); }

  // Independent finalization: all recorded attempts rehash even after auth/build/control failure.
  let integrity = [];
  try { integrity = inputs.rehash(); } catch (error) { failures.push(error); }
  if (!integrity.length || integrity.some(r => !r.unchanged)) failures.push(new Error('Input before/after identity/rehash failed'));
  if (work) {
    try { cleanupPrivate(work, TEMP, prefix); }
    catch (error) { cleanupPassed = false; failures.push(error); }
  }
  let final = finalizeReplay(report, failures, integrity, cleanupPassed);
  if (!reportDirectoryOwned) throw new Error('Fresh report directory could not be acquired; existing outputs untouched');
  try {
    final = persistReplay(final, outputs, reportDir);
  } catch (error) {
    // An independent last attempt removes only identity-checked own stale files/temporaries.
    try { outputs.removeFinals(reportDir); } catch (cleanupError) { console.error(cleanupError.message); }
    throw error;
  }
  // Only a readback-confirmed pair permits the workflow to upload final reports.
  process.stdout.write('first-stage-fstab-replay-final-pair-verified\n');
  if (!final.nativeReplayCompleted) process.exitCode = 1;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch(error => { console.error(String(error.message).slice(0, 4096)); process.exitCode = 1; });
}
