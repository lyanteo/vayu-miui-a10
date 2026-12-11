import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { CASES, caseArgs, validateResult } from './apex-namespace-source-probe-cases.mjs';
import { ADAPTER_CONTRACT, CLOSED_GATES, digest, fetchPinnedSource, makeProjection } from './apex-namespace-source-probe-source.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const lane = 'apex-namespace-source-probe';
const owned = `compat/${lane}`;
const temporary = '/home/runner/work/_temp';
const workspace = '/home/runner/work/vayu-miui-a10/vayu-miui-a10';
const compiler = '/usr/bin/x86_64-linux-gnu-g++-13';
const readelf = '/usr/bin/x86_64-linux-gnu-readelf';
const dpkg = '/usr/bin/dpkg-query';
const MiB = 1024 ** 2;
export const PROJECT_FILES = Object.freeze([
  `${owned}/pins.json`, `${owned}/backend.h`, `${owned}/harness.cpp`,
  `scripts/${lane}.mjs`, `scripts/${lane}-source.mjs`, `scripts/${lane}-cases.mjs`,
  `tests/${lane}.test.mjs`, `.github/workflows/${lane}.yml`, `docs/${lane}.md`,
].sort());

export function requireHosted(env = process.env, platform = process.platform, arch = process.arch, cwd = process.cwd()) {
  if (platform !== 'linux' || arch !== 'x64' || env.GITHUB_ACTIONS !== 'true'
    || env.GITHUB_REPOSITORY !== 'lyanteo/vayu-miui-a10' || env.RUNNER_ENVIRONMENT !== 'github-hosted'
    || env.RUNNER_OS !== 'Linux' || env.RUNNER_ARCH !== 'X64' || env.GITHUB_WORKSPACE !== workspace
    || cwd !== workspace || env.RUNNER_TEMP !== temporary || !/^[1-9][0-9]*$/.test(env.GITHUB_RUN_ID ?? '')
    || !/^[1-9][0-9]*$/.test(env.GITHUB_RUN_ATTEMPT ?? '') || !/^[a-f0-9]{40}$/.test(env.GITHUB_SHA ?? '')) {
    throw new Error('Exact GitHub hosted Linux x64 repository/workspace required');
  }
}

function canonicalDirectory(directory) {
  if (!path.isAbsolute(directory) || path.normalize(directory) !== directory) throw new Error('Canonical directory required');
  let current = '/';
  for (const part of directory.split('/').filter(Boolean)) {
    current = path.join(current, part);
    const stat = fs.lstatSync(current);
    if (!stat.isDirectory() || stat.isSymbolicLink()) throw new Error('Directory symlink rejected');
  }
}
const identity = stat => Object.fromEntries(['dev', 'ino', 'mode', 'nlink', 'uid', 'gid', 'size', 'mtimeNs', 'ctimeNs']
  .map(key => [key, String(stat[key])]));
const equal = (a, b) => JSON.stringify(a) === JSON.stringify(b);

export function readOrdinary(filename, maximum = MiB) {
  canonicalDirectory(path.dirname(filename));
  const before = fs.lstatSync(filename, { bigint: true });
  if (!before.isFile() || before.nlink !== 1n || before.size > BigInt(maximum)) throw new Error('Bounded ordinary single-link file required');
  const baseline = identity(before);
  const fd = fs.openSync(filename, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
  try {
    if (!equal(identity(fs.fstatSync(fd, { bigint: true })), baseline)) throw new Error('Input changed before read');
    const bytes = Buffer.alloc(Number(before.size)); let offset = 0;
    while (offset < bytes.length) {
      const count = fs.readSync(fd, bytes, offset, bytes.length - offset, null);
      if (!count) throw new Error('Short input');
      offset += count;
    }
    if (fs.readSync(fd, Buffer.alloc(1), 0, 1, null) !== 0
      || !equal(identity(fs.fstatSync(fd, { bigint: true })), baseline)
      || !equal(identity(fs.lstatSync(filename, { bigint: true })), baseline)) throw new Error('Input changed during read');
    return { bytes, identity: baseline, sha256: digest(bytes) };
  } finally { fs.closeSync(fd); }
}

function writeNew(filename, value, maximum = MiB) {
  const bytes = Buffer.from(value);
  if (bytes.length > maximum) throw new Error('Output budget exhausted');
  canonicalDirectory(path.dirname(filename));
  const fd = fs.openSync(filename, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600);
  try { fs.writeFileSync(fd, bytes); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
  if (!readOrdinary(filename, maximum).bytes.equals(bytes)) throw new Error('Output readback differs');
}

export function validatePins(pins) {
  if (pins.schema !== 1 || pins.repository !== 'https://android.googlesource.com/platform/system/core'
    || pins.revision !== '5aa0e4241029c80617a8e98b07f7f48ab6b3a3d7'
    || !Array.isArray(pins.files) || pins.files.length !== 2) throw new Error('Pinned Q source identity differs');
  const expected = [
    ['namespace', 'init/mount_namespace.cpp', 5493, '8bbc7633fb38a328172366e0a9327cc266588434b90ed18c77f313341d80e1e6', '5305dc7ef9489b0a1328914516e9a2447d5cd974'],
    ['init-ordering', 'init/init.cpp', 28332, '6b63a57a736a6f586fbc990fc978b4e5156eddafeb2e7f73765cc9d4a9c264f8', '6b03bc94d6c70f92917e224e1b71650ba81c445c'],
  ];
  const ranges = [
    [
      ['MakeShared', 36, 46, 380, 'e68a2fa3ef95cd1e47bfbdce30bd89fca3d270715ecb307d5d5ee7cd6c8f9d36'],
      ['MakePrivate', 48, 58, 383, '167014d20293feb0e88594fbfa86b65cf9be96b84a96fd83b597ebf84ed77325'],
      ['OpenMountNamespace', 60, 66, 206, '44c3bdbcfa21f25edeefb431f8827947f5acf032cd78bf0a842942ba53cd77cd'],
      ['GetMountNamespaceId', 68, 75, 224, '32892c05498216667e97b5ec8dc880033c29ae033206c6be1f306a34f2b855b9'],
      ['IsApexUpdatable', 77, 80, 147, 'ceb221bf543789087b1ef3875efb4b13d1f3b71ab7c563ae04c366f9d4da6679'],
      ['namespace-state', 82, 86, 167, '89dc1a466f86f5fc96d71174df715268c14d5449dffac7cdef1bf415ba07d03f'],
      ['SetupMountNamespaces', 90, 134, 2011, 'a58bb7ef61bf89a949ce46af885f3b6865732fb71d9fc9081db857259cf73029'],
    ],
    [['fatal-before-rc', 697, 706, 274, '5a12793f15e8567209809b4fb2941b5358c45c5d7ac4b41c6b1adfd8d7a94381']],
  ];
  pins.files.forEach((pin, index) => {
    if (!equal([pin.id, pin.member, pin.bytes, pin.sha256, pin.gitBlob], expected[index])
      || !Array.isArray(pin.ranges) || !equal(pin.ranges.map(range => [range.id, range.firstLine,
        range.lastLine, range.bytes, range.sha256]), ranges[index])) throw new Error('Exact source file/ranges differ');
  });
  return pins;
}

export function validateProject(projectRoot = root) {
  const pins = validatePins(JSON.parse(readOrdinary(path.join(projectRoot, owned, 'pins.json')).bytes));
  const plan = JSON.parse(readOrdinary(path.join(projectRoot, 'port-plan.json'), 2 * MiB).bytes);
  if (plan.target !== 'vayu' || plan.readyToPackage !== false || plan.readyToFlash !== false
    || plan.deviceBootTested !== false) throw new Error('Closed project readiness gates required');
  const files = PROJECT_FILES.map(relative => ({ relative, ...readOrdinary(path.join(projectRoot, relative)) }));
  return { pins, files };
}

// Host tools never inherit LD_PRELOAD, compiler search-path overrides, credentials or shell hooks.
function host(command, args, cwd, milliseconds = 15000) {
  return spawnSync(command, args, { cwd, encoding: 'utf8', timeout: milliseconds, maxBuffer: MiB,
    env: { PATH: '/usr/bin:/bin', LANG: 'C', LC_ALL: 'C', TMPDIR: cwd }, stdio: ['ignore', 'pipe', 'pipe'] });
}
function requireExit(result, label) {
  if (result.error || result.signal || result.status !== 0) throw new Error(`${label} failed (${result.status ?? result.signal ?? 'spawn'}): ${(result.stderr ?? '').slice(0, 512)}`);
}

export function parseDepfile(text) {
  const joined = text.replace(/\\\r?\n/g, ' ');
  const delimiter = joined.indexOf(':');
  if (delimiter < 1 || !joined.slice(0, delimiter).endsWith('probe.o')) throw new Error('One probe depfile required');
  const body = joined.slice(delimiter + 1);
  if (body.includes('\\') || body.includes(':') || /[\0\r]/.test(body)) throw new Error('Unescaped canonical dependency paths required');
  const names = body.trim().split(/\s+/);
  if (!names.length || names.length > 512 || names.some(name => !path.isAbsolute(name) || path.normalize(name) !== name)) throw new Error('Bounded absolute dependency list required');
  return [...new Set(names)].sort();
}

export function validateSymbols(text) {
  const imports = [];
  for (const line of text.split('\n')) {
    const match = line.match(/^\s*\d+:\s+[0-9a-f]+\s+\d+\s+\S+\s+\S+\s+\S+\s+UND\s+(\S+)/);
    if (match) imports.push(match[1].split('@')[0]);
  }
  if (!imports.length || imports.some(name => /^(mount|umount2?|unshare|setns|open(?:at)?(?:64)?|readlink(?:at)?|exec\w*|system|popen|posix_spawn\w*|ioctl|socket|connect)$/.test(name))) {
    throw new Error('Forbidden host operation imported by native projection');
  }
  // The sole direct syscall call site is the harmless getpid denial control in harness.cpp.
  return [...new Set(imports)].sort();
}

export function verifyReportPair(directory) {
  const reportBytes = readOrdinary(path.join(directory, `${lane}.json`), 128 * 1024).bytes;
  const summary = readOrdinary(path.join(directory, 'summary.md'), 8192).bytes;
  const completion = JSON.parse(readOrdinary(path.join(directory, 'completion.json'), 8192).bytes);
  const report = JSON.parse(reportBytes);
  if (completion.schema !== 1 || report.schema !== 1 || report.lane !== lane
    || digest(reportBytes) !== completion.reportSha256 || digest(summary) !== completion.summarySha256
    || completion.status !== report.status || !['modeled-source-controls-passed', 'blocked-source-probe-incomplete'].includes(report.status)
    || !equal(completion.reviewFiles, PROJECT_FILES)
    || Object.keys(CLOSED_GATES).some(key => report[key] !== false || completion[key] !== false)) throw new Error('Report/completion/gates differ');
  if (!Array.isArray(report.errors) || report.errors.some(error => typeof error !== 'string')
    || !Array.isArray(report.controls)) throw new Error('Malformed report fields');
  if (report.status === 'modeled-source-controls-passed') {
    if (report.errors.length || report.controls.length !== CASES.length + 1
      || report.controls.some(control => control.passed !== true) || report.inputIntegrity?.unchanged !== true
      || report.sourceProjectionCompleted !== true || report.nativeHarnessBuilt !== true
      || report.nativeHarnessExecuted !== true) throw new Error('Successful report lacks all controls/integrity');
    validatePins(report.sourcePins);
    const denial = report.controls[0];
    if (!equal(denial, { id: 'seccomp-blocks-getpid', status: null, signal: 'SIGSYS', passed: true })) throw new Error('Successful report denial control differs');
    for (const [index, c] of CASES.entries()) {
      const { id, passed, ...value } = report.controls[index + 1];
      if (id !== c.id || passed !== true) throw new Error('Successful report case identity differs');
      validateResult(value, c);
    }
  }
  return { report, completion };
}

function verifyInputs(rows) {
  return rows.map(row => {
    try {
      const after = readOrdinary(row.file, row.maximum);
      return { file: row.file, role: row.role, sha256: row.sha256, identity: row.identity,
        unchanged: row.sha256 === after.sha256 && equal(row.identity, after.identity) };
    } catch { return { file: row.file, role: row.role, sha256: row.sha256, unchanged: false }; }
  });
}

export async function run() {
  requireHosted(); // Before any filesystem write, network request, compiler or child execution.
  canonicalDirectory(workspace); canonicalDirectory(temporary);
  const work = path.join(temporary, `${lane}-${process.env.GITHUB_RUN_ID}-${process.env.GITHUB_RUN_ATTEMPT}`);
  fs.mkdirSync(work, { mode: 0o700 }); // Exact run/attempt ownership; refuse preexisting outputs.
  const reportDirectory = path.join(work, 'reports'), evidence = path.join(work, 'evidence');
  fs.mkdirSync(reportDirectory, { mode: 0o700 }); fs.mkdirSync(evidence, { mode: 0o700 });
  const rows = [], controls = [], errors = [];
  const report = { schema: 1, lane, status: 'incomplete', executionScope: 'host-native-memory-only-source-projection',
    sourceProjectionCompleted: false, nativeHarnessBuilt: false, nativeHarnessExecuted: false,
    run: process.env.GITHUB_RUN_ID, attempt: process.env.GITHUB_RUN_ATTEMPT, commit: process.env.GITHUB_SHA,
    backendAssumption: 'Absent /apex and a directory without an independent mount both reject modeled private propagation; no observed kernel behavior.',
    adapterContract: ADAPTER_CONTRACT,
    knownNeverallowBaseline: { checks: 5350, failures: 16, conflictingAllows: 8, bypassUsed: false },
    ...CLOSED_GATES, controls, errors };
  const capture = (filename, role, maximum = MiB) => {
    const result = readOrdinary(filename, maximum);
    rows.push({ file: filename, role, maximum, sha256: result.sha256, identity: result.identity });
    return result.bytes;
  };
  const save = (name, bytes, maximum = MiB) => { const filename = path.join(evidence, name); writeNew(filename, bytes, maximum); return filename; };
  const toolEvidence = (id, command, args) => {
    const result = host(command, args, work, command === compiler ? 60000 : 15000);
    save(`${id}.log`, `${result.stdout ?? ''}${result.stderr ?? ''}`);
    requireExit(result, id); return result;
  };
  try {
    if (process.env.APEX_NAMESPACE_SOURCE_PROBE_TESTS !== 'success'
      || process.env.APEX_NAMESPACE_SOURCE_PROBE_TOOLS !== 'success') throw new Error('Focused JS tests and host tools must pass first');
    const checked = validateProject();
    for (const file of checked.files) capture(path.join(root, file.relative), 'project');
    capture(path.join(root, 'port-plan.json'), 'closed-gates', 2 * MiB);
    const pins = checked.pins, sources = {};
    // Two small fixed members, at most three bounded HTTP attempts each; no archive fetch.
    const fetched = await Promise.allSettled(pins.files.map(pin => fetchPinnedSource(pin, pins)));
    let fetchFailure;
    for (const [index, result] of fetched.entries()) {
      if (result.status === 'rejected') { fetchFailure ??= result.reason; continue; }
      const pin = pins.files[index]; sources[pin.id] = result.value;
      capture(save(`${pin.id}-original.cpp`, result.value), 'raw-pinned-source');
    }
    if (fetchFailure) throw fetchFailure;
    const projection = makeProjection(sources, pins);
    report.sourcePins = pins; report.projection = { sha256: projection.sha256, ranges: projection.observations };
    report.sourceProjectionCompleted = true;
    const projectionFile = path.join(work, 'projection.inc'); writeNew(projectionFile, projection.text);
    capture(projectionFile, 'exact-projection'); save('projection.inc', projection.text);
    for (const filename of ['backend.h', 'harness.cpp']) {
      const bytes = capture(path.join(root, owned, filename), 'adapter-original');
      const destination = path.join(work, filename); writeNew(destination, bytes); capture(destination, 'adapter-build-copy');
    }
    report.adapters = ['backend.h', 'harness.cpp'].map(filename => ({ file: `${owned}/${filename}`,
      sha256: digest(readOrdinary(path.join(work, filename)).bytes) }));
    for (const tool of [compiler, readelf, dpkg]) capture(fs.realpathSync(tool), 'host-tool', 64 * MiB);
    toolEvidence('compiler-version', compiler, ['--version']); toolEvidence('readelf-version', readelf, ['--version']);
    const packages = toolEvidence('packages', dpkg, ['-W', '-f=${binary:Package}\t${Version}\t${Architecture}\n',
      'g++-13', 'gcc-13', 'libstdc++-13-dev', 'libc6-dev', 'linux-libc-dev', 'binutils']);
    report.hostPackages = packages.stdout.trim().split('\n');
    const object = path.join(work, 'probe.o'), executable = path.join(work, 'probe');
    const depfile = path.join(work, 'probe.d');
    const args = ['-std=c++17', '-O0', '-g0', '-Wall', '-Wextra', '-Werror', '-Wno-unused-function',
      '-fPIE', '-fstack-protector-strong', '-MD', '-MF', depfile, '-I', work, '-c', path.join(work, 'harness.cpp'), '-o', object];
    // -MD includes every host header, including transitive standard/kernel headers.
    report.compileArgs = args;
    toolEvidence('compile', compiler, args); capture(object, 'native-object', 4 * MiB);
    const dependencyText = readOrdinary(depfile).bytes; save('dependencies.d', dependencyText);
    const dependencies = parseDepfile(dependencyText.toString('utf8'));
    const allowedProject = new Set(['harness.cpp', 'backend.h', 'projection.inc'].map(name => path.join(work, name)));
    for (const dependency of dependencies) {
      if (!allowedProject.has(dependency) && !dependency.startsWith('/usr/include/')
        && !dependency.startsWith('/usr/lib/gcc/x86_64-linux-gnu/13/include/')) throw new Error('Unexpected compiler dependency root');
      capture(dependency, 'compiler-header', 4 * MiB);
    }
    if ([...allowedProject].some(name => !dependencies.includes(name))) throw new Error('Adapter/projection dependency missing');
    report.dependencies = dependencies;
    const linkArgs = [object, '-pie', '-Wl,-z,relro,-z,now,-z,noexecstack', '-o', executable];
    report.linkArgs = linkArgs; toolEvidence('link', compiler, linkArgs);
    capture(executable, 'native-executable', 4 * MiB); report.nativeHarnessBuilt = true;
    const symbols = toolEvidence('symbols', readelf, ['--wide', '--symbols', executable]);
    report.imports = validateSymbols(symbols.stdout);
    const elf = toolEvidence('elf', readelf, ['--wide', '--file-header', '--program-headers', '--dynamic', executable]);
    report.dynamicDependencies = [...elf.stdout.matchAll(/\(NEEDED\).*\[([^\]]+)\]/g)].map(match => match[1]);
    if (!report.dynamicDependencies.length || report.dynamicDependencies.some(name => !['libstdc++.so.6', 'libgcc_s.so.1', 'libc.so.6', 'libm.so.6'].includes(name))) throw new Error('Unexpected host shared library dependency');
    const denial = host(executable, ['--blocked-getpid-control'], work);
    controls.push({ id: 'seccomp-blocks-getpid', status: denial.status, signal: denial.signal,
      passed: !denial.error && denial.status === null && denial.signal === 'SIGSYS' && denial.stdout === '' && denial.stderr === '' });
    if (!controls[0].passed) throw new Error('Required seccomp denial control failed');
    report.nativeHarnessExecuted = true;
    for (const c of CASES) {
      const result = host(executable, caseArgs(c), work);
      save(`case-${c.id}.json`, JSON.stringify({ id: c.id, args: caseArgs(c), status: result.status,
        signal: result.signal, stdout: result.stdout, stderr: result.stderr }, null, 2) + '\n');
      requireExit(result, c.id);
      if (result.stderr !== '' || Buffer.byteLength(result.stdout) > 16384) throw new Error('Unexpected native fixture output');
      const value = JSON.parse(result.stdout); validateResult(value, c);
      controls.push({ id: c.id, passed: true, ...value });
    }
    report.status = 'modeled-source-controls-passed';
  } catch (error) { errors.push(String(error.message).slice(0, 1024)); report.status = 'blocked-source-probe-incomplete'; }
  finally {
    const finalInputs = verifyInputs(rows);
    save('input-integrity.json', JSON.stringify(finalInputs, null, 2) + '\n', 2 * MiB);
    report.inputIntegrity = { tracked: rows.length, unchanged: finalInputs.length > 0 && finalInputs.every(row => row.unchanged),
      manifestSha256: digest(readOrdinary(path.join(evidence, 'input-integrity.json'), 2 * MiB).bytes) };
    if (!report.inputIntegrity.unchanged) { errors.push('Input identity/hash changed'); report.status = 'blocked-source-probe-incomplete'; }
  }
  const summary = `# APEX namespace source probe\n\nStatus: ${report.status}.\n\n`
    + `${controls.filter(c => c.passed).length}/${CASES.length + 1} controls passed. `
    + 'The mountpoint prerequisite is a memory backend assumption. No observed kernel mount behavior, '
    + 'Xiaomi binary equivalence, first-stage handoff or boot result is established. All readiness gates remain false.\n';
  const bytes = Buffer.from(JSON.stringify(report, null, 2) + '\n');
  writeNew(path.join(reportDirectory, `${lane}.json`), bytes, 128 * 1024);
  writeNew(path.join(reportDirectory, 'summary.md'), summary);
  const completion = { schema: 1, reportSha256: digest(bytes), summarySha256: digest(summary), status: report.status,
    reviewFiles: PROJECT_FILES, evidenceDirectory: evidence, ...CLOSED_GATES };
  writeNew(path.join(reportDirectory, 'completion.json'), JSON.stringify(completion, null, 2) + '\n');
  verifyReportPair(reportDirectory);
  // Deliberately no GITHUB_OUTPUT writes from the collector. The workflow verifies completion separately.
  process.stdout.write(JSON.stringify({ status: report.status, reports: reportDirectory, evidence }) + '\n');
  return errors.length ? 1 : 0;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    if (process.argv.length > 3 || (process.argv[2] && !['preflight', 'verify-reports'].includes(process.argv[2]))) throw new Error('Only preflight or verify-reports arguments are supported');
    if (process.argv[2] === 'preflight') { validateProject(); process.stdout.write('APEX namespace source probe preflight passed; no native execution.\n'); }
    else if (process.argv[2] === 'verify-reports') {
      requireHosted();
      const directory = path.join(temporary, `${lane}-${process.env.GITHUB_RUN_ID}-${process.env.GITHUB_RUN_ATTEMPT}`, 'reports');
      verifyReportPair(directory); process.stdout.write('Verified bounded report/completion pair.\n');
    }
    else process.exitCode = await run();
  } catch (error) { process.stderr.write(`APEX namespace source probe blocked: ${String(error.message).slice(0, 1024)}\n`); process.exitCode = 1; }
}
