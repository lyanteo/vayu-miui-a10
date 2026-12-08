import assert from 'node:assert/strict';
import test from 'node:test';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { tmpdir } from 'node:os';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  PINS, gates, policyModel, effectiveObligations, compareObligations, ioctlIntervals,
  verifyRunMetadata, verifyReports, serviceIdentity, compareNativeIdentity, sha256,
  assertStockContract, parseStrictDiagnostics, preservationProbes, permissionControls,
  requireHostedPolicyRunner,
  APPROVED_LOCAL_TEMP, prepareLocalReportOutput, writeBoundedReportFile, createCacheIntegrityTracker, withCacheIntegrity,
} from '../scripts/policy-domain-adaptation.mjs';

const model = text => policyModel(new Map([['fixture.cil', text]]));
const edges = (obligations, type, direction) => obligations.nodes[type][direction]
  .flatMap(row => row.permissions.map(permission => `${row.peer}:${row.class}:${permission}`)).sort();

test('domain obligations expand transitive mappings, repeated attribute sets and complement expressions', () => {
  const policy = model(`
    (type q) (type client) (type excluded) (type object)
    (typeattribute domain) (typeattributeset domain (q client excluded))
    (typeattribute q_30_0) (typeattributeset q_30_0 (q))
    (typeattribute clients) (typeattributeset clients (q_30_0)) (typeattributeset clients (client))
    (typeattribute allowed) (typeattributeset allowed (and (domain) (not (excluded))))
    (typeattribute both) (typeattributeset both (xor (clients) (client)))
    (class binder (call transfer)) (class file (read write open))
    (allow allowed object (file (read open)))
    (allow client q_30_0 (binder (call)))
    (allow both client (binder (transfer)))
  `);
  assert.deepEqual([...policy.expand('allowed')].sort(), ['client', 'q']);
  assert.deepEqual([...policy.expand('both')], ['q']);
  const expanded = effectiveObligations(policy, ['q', 'object']);
  assert.deepEqual(edges(expanded, 'q', 'outgoing'), ['client:binder:transfer', 'object:file:open', 'object:file:read']);
  assert.deepEqual(edges(expanded, 'q', 'incoming'), ['client:binder:call']);
  assert.deepEqual(edges(expanded, 'object', 'incoming'), ['client:file:open', 'client:file:read', 'q:file:open', 'q:file:read']);
  assert.equal(expanded.nodes.q.attributes.includes('q_30_0'), true);
  assert.equal(expanded.preConstraintTypeEnforcementCompleteForSelectedInputs, true);
  assert.equal(expanded.kernelEffectiveAccessProven, false);
});

test('self applies to each subject without creating cross-domain grants and dontaudit grants nothing', () => {
  const expanded = effectiveObligations(model(`
    (type a) (type b) (typeattribute all_domains) (typeattributeset all_domains (a b))
    (class process (getattr ptrace)) (allow all_domains self (process (getattr)))
    (dontaudit a b (process (ptrace))) (neverallow a b (process (ptrace)))
  `), ['a', 'b']);
  assert.deepEqual(edges(expanded, 'a', 'outgoing'), ['a:process:getattr']);
  assert.deepEqual(edges(expanded, 'a', 'incoming'), ['a:process:getattr']);
  assert.deepEqual(edges(expanded, 'b', 'outgoing'), ['b:process:getattr']);
  assert.equal(expanded.nodes.a.diagnosticRules[0].grantsAccess, false);
  assert.equal(expanded.nodes.a.restrictions.length, 1);
});

test('aliases, common class permissions and permission expressions resolve before comparison', () => {
  const policy = model(`
    (type a) (type file_t) (typealias alias_t) (typealiasactual alias_t file_t)
    (class file (open)) (common common_file (read write)) (classcommon file common_file)
    (allow a alias_t (file (not (write))))
  `);
  const expanded = effectiveObligations(policy, ['a']);
  assert.deepEqual(edges(expanded, 'a', 'outgoing'), ['file_t:file:open', 'file_t:file:read']);
  assert.throws(() => effectiveObligations(model('(type a) (type b) (class file (open)) (allow a b (file (invented)))'), ['a']), /Unknown file permission/);
});

test('unknown CIL semantics, unresolved names, cycles and active type bounds stop the finite model', () => {
  assert.throws(() => model('(booleanif test ((allow a b (file (open)))))'), /Unmodeled CIL construct/);
  assert.throws(() => model('(typeattribute a) (typeattributeset a (missing))'), /Unresolved CIL type/);
  assert.throws(() => model('(typeattribute a) (typeattribute b) (typeattributeset a (b)) (typeattributeset b (a))'), /Cyclic/);
  assert.throws(() => model('(type a) (typeattributeset unknown (a))'), /Undeclared/);
  assert.throws(() => effectiveObligations(model('(type a) (type b) (typebounds b a)'), ['a']), /Type bounds/);
});

test('transition source, executable, result, filename and MLS/role constraints remain obligations', () => {
  const policy = model(`
    (type init) (type daemon) (type exec_t) (type peer)
    (role object_r) (roletype object_r daemon)
    (class process (transition)) (class file (open))
    (allow init daemon (process (transition)))
    (allow daemon exec_t (file (open)))
    (typetransition init exec_t process daemon)
    (typetransition daemon exec_t file "named" peer)
    (mlsconstrain (file (open)) (eq l1 l2))
    (genfscon proc /test (u object_r exec_t ((s0) (s0))))
  `);
  const expanded = effectiveObligations(policy, ['daemon', 'exec_t']);
  assert.equal(expanded.nodes.daemon.transitions.length, 2);
  assert.deepEqual(expanded.nodes.daemon.transitions[0].sources, ['init']);
  assert.deepEqual(expanded.nodes.daemon.transitions[0].targets, ['exec_t']);
  assert.deepEqual(expanded.nodes.daemon.transitions[0].result, ['daemon']);
  assert.equal(expanded.nodes.daemon.transitions[1].filename, '"named"');
  assert.equal(expanded.nodes.daemon.roleRules.length, 1);
  assert.equal(expanded.constraints[0].runtimeIdentityAndLevelsEvaluated, false);
  assert.match(expanded.filesystemContexts[0].cil, /genfscon proc/);
});

test('extended ioctl rules are canonical ranges and do not replace ordinary ioctl permission', () => {
  assert.deepEqual(ioctlIntervals(['0x1', ['range', '2', '4'], '3', ['range', '9', '10']]), [[1, 4], [9, 10]]);
  assert.throws(() => ioctlIntervals([['range', '4', '2']]), /Reversed/);
  assert.throws(() => ioctlIntervals(['65536']), /Out-of-range/);
  const policy = model(`(type a) (type target) (class chr_file (ioctl open))
    (allow a target (chr_file (open)))
    (allowx a target (ioctl chr_file ((range 0x1000 0x1003) 0x1005)))`);
  const expanded = effectiveObligations(policy, ['a']);
  assert.deepEqual(edges(expanded, 'a', 'outgoing'), ['target:chr_file:open']);
  assert.deepEqual(expanded.nodes.a.allowx[0].intervals, [[4096, 4099], [4101, 4101]]);
});

test('comparison preserves unmapped peer gaps and inbound Binder/callback differences', () => {
  const subject = { donor: 'q', stock: 'r', serviceType: 'service' };
  const q = effectiveObligations(model(`(type q) (type q_exec) (type service) (type qpeer)
    (class binder (call transfer)) (class chr_file (ioctl))
    (allow qpeer q (binder (call transfer))) (allow q qpeer (binder (transfer)))
    (allow q q_exec (chr_file (ioctl))) (allowx q q_exec (ioctl chr_file ((range 1 4))))`), ['q', 'q_exec', 'service']);
  const r = effectiveObligations(model(`(type r) (type r_exec) (type service) (type rpeer)
    (class binder (call transfer)) (class chr_file (ioctl))
    (allow rpeer r (binder (call)))
    (allow r r_exec (chr_file (ioctl))) (allowx r r_exec (ioctl chr_file ((range 3 6))))`), ['r', 'r_exec', 'service']);
  const compared = compareObligations(q, r, subject).find(row => row.facet === 'domain');
  assert.deepEqual(compared.directions.find(row => row.direction === 'incoming').donorOnly,
    ['qpeer:binder:call', 'qpeer:binder:transfer']);
  assert.equal(compared.unknownPeersAreNotRenamed, true);
  assert.deepEqual(compared.extendedDirections[0].differences,
    [{ peerClassOperation: 'r_exec:chr_file:ioctl', donorOnly: [[1, 2]], stockOnly: [[5, 6]] }]);
  assert.equal(compared.extendedDirections[0].kernelIoctlDecisionProven, false);
});

test('run pins reject new heads, attempts, repository identities and workflow substitutions', () => {
  const pin = PINS.runs.audit;
  const run = { id: pin.id, head_sha: pin.commit, path: pin.workflow, repository: { full_name: PINS.repository },
    status: 'completed', conclusion: 'success', run_attempt: 1 };
  assert.equal(verifyRunMetadata(run, pin).commit, pin.commit);
  for (const changed of [{ head_sha: '0'.repeat(40) }, { id: 'latest' }, { run_attempt: 2 },
    { repository: { full_name: 'other/repository' } }, { path: '.github/workflows/other.yml' }, { conclusion: 'failure' }]) {
    assert.throws(() => verifyRunMetadata({ ...run, ...changed }, pin), /Pinned run provenance differs/);
  }
});

test('reports require exact bytes before their contents can authorize analysis', () => {
  const root = fs.mkdtempSync(path.join(tmpdir(), 'policy-domain-report-test-'));
  try {
    const filename = path.join(root, 'report.json'); fs.writeFileSync(filename, '{}');
    assert.throws(() => verifyReports({ platform: filename, candidate: filename, audit: filename }), /Pinned report checksum differs: platform/);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('a missing executable or equal service-name strings never establish domain implementation identity', () => {
  const subject = PINS.subjects[0];
  const audit = { binaries: [], binaryCandidatesNotInspected: [{ role: 'donor', path: subject.donorPath, reason: 'not a regular file' }],
    serviceConfiguration: { services: [] }, policyManifest: { donor: [], base: [] } };
  const identity = serviceIdentity(audit, subject);
  assert.deepEqual(identity.donor, []);
  assert.deepEqual(identity.stock, []);
  assert.equal(identity.missingBinaryEvidence.length, 1);
  assert.equal(identity.implementationCompatibilityProven, false);
  assert.equal(identity.transactionCodesAndParcelSemanticsProven, false);
  assert.equal(identity.binariesByteIdentical, false);
});

test('native comparison binds file bytes, inode report and both security xattrs', () => {
  const expected = { path: 'donor:/system/bin/perfservice', bytes: 4, sha256: 'binaryhash', sourceInode: 'inode report',
    sourceSecurity: { attributes: { 'security.selinux': { bytes: 4, hex: '00010203' }, 'security.capability': { bytes: 0, hex: '' } } } };
  const actual = { regular: true, bytes: 4, sha256: 'binaryhash', sourceInodeSha256: sha256('inode report'),
    attributes: { 'security.selinux': { bytes: 4, hex: '00010203' }, 'security.capability': { bytes: 0, hex: '' } } };
  assert.equal(compareNativeIdentity(expected, actual).protocolCompatibilityProven, false);
  assert.throws(() => compareNativeIdentity(expected, { ...actual, sha256: 'other' }), /identity differs/);
  assert.throws(() => compareNativeIdentity(expected, { ...actual, sourceInodeSha256: sha256('other inode') }), /identity differs/);
  assert.throws(() => compareNativeIdentity(expected, { ...actual, attributes: { ...actual.attributes, 'security.capability': { bytes: 1, hex: 'ff' } } }), /xattr differs/);
  assert.equal(compareNativeIdentity(undefined, { regular: false }).implementationIdentified, false);
  assert.throws(() => compareNativeIdentity(undefined, { regular: true }), /unidentified/);
});

function contractFixture() {
  const contract = fs.readFileSync(new URL('../compat/policy-domain-adaptation/stock-contract.cil', import.meta.url), 'utf8');
  const declarations = ['init', 'servicemanager', 'system_server', 'gpu_device', ...PINS.subjects.flatMap(subject => [subject.stock, `${subject.stock}_exec`, subject.serviceType])]
    .map(name => `(type ${name})`).join('\n');
  const classes = '(class file (read getattr map execute open entrypoint write)) (class process (transition siginh rlimitinh)) '
    + '(class binder (call transfer)) (class service_manager (add find)) (class fd (use)) (class chr_file (open ioctl))';
  const transitions = PINS.subjects.map(subject => `(typetransition init ${subject.stock}_exec process ${subject.stock})`).join('\n');
  return { contract, policy: model(`${declarations}\n${classes}\n${contract}\n${transitions}`) };
}

test('reviewed stock contract must add no permissions, executable assignments, types or aliases', () => {
  const { contract, policy } = contractFixture();
  const obligations = effectiveObligations(policy, PINS.subjects.flatMap(subject => [subject.stock, `${subject.stock}_exec`, subject.serviceType]));
  assert.equal(assertStockContract(contract, obligations).allGrantsAlreadyInStock, true);
  assert.equal(assertStockContract(contract, obligations).transitions.length, 2);
  assert.throws(() => assertStockContract(contract.replace('(read getattr map execute open)', '(read write map execute open)'), obligations), /would widen/);
  assert.throws(() => assertStockContract(`${contract}\n(typealias q)`, obligations), /statement count/);
});

test('per-domain negative controls challenge real execute, transition, entrypoint, registration, Binder and FD grants', () => {
  const controls = permissionControls();
  assert.equal(controls.length, 12);
  for (const subject of PINS.subjects) {
    assert.deepEqual(controls.filter(control => control.id.startsWith(`${subject.id}-`)).map(control => control.permission),
      ['execute', 'transition', 'entrypoint', 'add', 'call', 'use']);
  }
});

test('Q preservation probes require the real expanded grant and do not remove it to pass', () => {
  const q = model('(type vpsservice) (type perfservice) (type ashmem_device) (class chr_file (open)) '
    + '(typeattribute clients) (typeattributeset clients (vpsservice perfservice)) (allow clients ashmem_device (chr_file (open)))');
  const donor = effectiveObligations(q, ['vpsservice', 'perfservice']);
  const probes = preservationProbes({ donor });
  assert.deepEqual(probes.map(probe => probe.expectedStrictResult), ['neverallow-rejection', 'neverallow-rejection']);
  assert.equal(probes.every(probe => probe.sourceRuleIds.length === 1 && !probe.implementationUseProven), true);
  const absent = effectiveObligations(model('(type vpsservice) (type perfservice)'), ['vpsservice', 'perfservice']);
  assert.throws(() => preservationProbes({ donor: absent }), /obligation disappeared/);
});

test('strict diagnostics retain historical failed checks and reject unrecognized compiler blocks', () => {
  const conflicts = parseStrictDiagnostics('neverallow check failed at test.cil:1\n  (neverallow blocked service (service_manager (add)))\n'
    + '    allow at other.cil:2\n      (allow q service (service_manager (add find)))\n');
  assert.deepEqual(conflicts, [{ neverallow: '(neverallow blocked service (service_manager (add)))', allow: '(allow q service (service_manager (add find)))' }]);
  assert.throws(() => parseStrictDiagnostics('neverallow check failed at no-forms\n'), /Unrecognized/);
});

test('all migration, runtime and ROM gates remain false independently of compiler controls', () => {
  assert.equal(Object.values(gates()).every(value => value === false), true);
  assert.equal(gates().strictCandidateEligibility, false);
  const workflow = fs.readFileSync(new URL('../.github/workflows/policy-domain-adaptation.yml', import.meta.url), 'utf8');
  assert.equal(workflow.includes('run-id: \'48029499436\''), true);
  assert.equal(workflow.includes('workflow_dispatch:'), true);
  assert.equal(workflow.includes('secilc -N'), false);
  assert.equal(workflow.includes('policy-domain-adaptation-evidence/'), true);
});

test('forbidden non-text CLI invocations leave no output, filesystem mutations or external tool attempts', () => {
  const root = fs.mkdtempSync(path.join(tmpdir(), 'policy-domain-host-guard-'));
  const cwd = path.join(root, 'fresh-cwd'); fs.mkdirSync(cwd);
  const preload = path.join(root, 'observe.cjs');
  const marker = path.join(root, 'forbidden-side-effect');
  fs.writeFileSync(preload, `
    const fs = require('node:fs'), cp = require('node:child_process');
    const record = fs.writeFileSync.bind(fs);
    const fail = name => () => { record(process.env.POLICY_DOMAIN_TEST_MARKER, name); throw new Error('Forbidden side effect: '+name); };
    for (const name of ['mkdirSync','mkdtempSync','writeFileSync','appendFileSync','unlinkSync','rmSync','renameSync','truncateSync','ftruncateSync']) fs[name] = fail(name);
    for (const name of ['spawn','spawnSync','exec','execSync','execFile','execFileSync']) cp[name] = fail(name);
    require('node:module').syncBuiltinESMExports();
  `);
  try {
    const cli = fileURLToPath(new URL('../scripts/policy-domain-adaptation.mjs', import.meta.url));
    for (const host of [{ GITHUB_ACTIONS: 'false', RUNNER_OS: 'Android', RUNNER_ENVIRONMENT: '' },
      { GITHUB_ACTIONS: 'true', RUNNER_OS: 'Linux', RUNNER_ENVIRONMENT: 'self-hosted' }]) {
      for (const args of [[], ['--out', path.join(cwd, 'forbidden-output')], ['--preflight-only']]) {
        const result = spawnSync(process.execPath, ['--require', preload, cli, ...args], { cwd, encoding: 'utf8', timeout: 15000,
          env: { ...process.env, ...host, NODE_OPTIONS: '', POLICY_DOMAIN_TEST_MARKER: marker } });
        assert.equal(result.status, 1);
        assert.match(result.stderr, /GitHub-hosted Linux runner/);
        assert.equal(result.stdout, '');
        assert.equal(fs.existsSync(marker), false, 'no mutation or external tool may be attempted, including the failure writer');
        assert.deepEqual(fs.readdirSync(cwd), []);
      }
    }
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('domain inspection rejects another repository, nonnumeric runs and another host architecture', () => {
  const env = { GITHUB_ACTIONS: 'true', RUNNER_OS: 'Linux', RUNNER_ENVIRONMENT: 'github-hosted',
    GITHUB_REPOSITORY: PINS.repository, GITHUB_RUN_ID: '48029499436' };
  assert.doesNotThrow(() => requireHostedPolicyRunner(env, 'linux', 'x64'));
  for (const change of [{ GITHUB_REPOSITORY: 'another/repository' }, { GITHUB_RUN_ID: 'latest' }, { GITHUB_RUN_ID: '' }]) {
    assert.throws(() => requireHostedPolicyRunner({ ...env, ...change }, 'linux', 'x64'), /selected repository and numeric run/);
  }
  assert.throws(() => requireHostedPolicyRunner(env, 'linux', 'arm64'), /x64 architecture/);
  assert.throws(() => requireHostedPolicyRunner(env, 'android', 'arm64'), /GitHub-hosted Linux runner/);
});

test('local report writes require a fresh bounded destination and reject existing files, directories and symlinks', () => {
  const root = fs.mkdtempSync(path.join(tmpdir(), 'policy-domain-output-guard-'));
  try {
    const destination = path.join(root, 'vayu-policy-domain-adaptation-fresh');
    const context = prepareLocalReportOutput(destination, root);
    writeBoundedReportFile(context, 'summary.md', 'first');
    writeBoundedReportFile(context, 'summary.md', 'second');
    assert.equal(fs.readFileSync(path.join(destination, 'summary.md'), 'utf8'), 'second');
    assert.throws(() => prepareLocalReportOutput(destination, root), /EEXIST/);
    assert.throws(() => prepareLocalReportOutput(path.join(root, 'arbitrary-file'), root), /Text-only output/);
    assert.throws(() => prepareLocalReportOutput(path.join(root, 'nested/vayu-policy-domain-adaptation-bad'), root), /Text-only output/);
    const missingRoot = path.join(root, 'unavailable-approved-root');
    assert.throws(() => prepareLocalReportOutput(path.join(root, 'arbitrary-project-path'), missingRoot), /Text-only output/);
    assert.equal(fs.existsSync(missingRoot), false);
    assert.throws(() => prepareLocalReportOutput(undefined, missingRoot), { code: 'ENOENT' });
    assert.throws(() => writeBoundedReportFile(context, '../other', 'bad'), /filename or size/);
    assert.throws(() => writeBoundedReportFile(context, 'error.json', 'x'.repeat(32769)), /filename or size/);
    const victim = path.join(root, 'victim'); fs.writeFileSync(victim, 'keep');
    fs.symlinkSync(victim, path.join(destination, 'error.json'));
    assert.throws(() => writeBoundedReportFile(context, 'error.json', 'bad'));
    assert.equal(fs.readFileSync(victim, 'utf8'), 'keep');
    fs.unlinkSync(path.join(destination, 'summary.md'));
    fs.symlinkSync(victim, path.join(destination, 'summary.md'));
    assert.throws(() => writeBoundedReportFile(context, 'summary.md', 'bad'));
    assert.equal(fs.readFileSync(victim, 'utf8'), 'keep');
    const symlink = path.join(root, 'vayu-policy-domain-adaptation-linked'); fs.symlinkSync(destination, symlink);
    assert.throws(() => prepareLocalReportOutput(symlink, root), /EEXIST/);
    const automatic = prepareLocalReportOutput(undefined, root);
    assert.equal(path.dirname(automatic.directory), root);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('text-only CLI rejects arbitrary or reused output before report reads and writes', () => {
  const root = fs.mkdtempSync(path.join(tmpdir(), 'policy-domain-text-guard-'));
  const cli = fileURLToPath(new URL('../scripts/policy-domain-adaptation.mjs', import.meta.url));
  const run = output => spawnSync(process.execPath, [cli, '--text-only', '--out', output,
    '--platform-report', path.join(root, 'not-read.json')], { cwd: root, encoding: 'utf8', timeout: 15000, env: { ...process.env, NODE_OPTIONS: '' } });
  try {
    const arbitrary = path.join(root, 'arbitrary-project-path');
    let result = run(arbitrary);
    assert.equal(result.status, 1); assert.match(result.stderr, /Text-only output/);
    assert.deepEqual(fs.readdirSync(root), []);
    // On the phone test the approved root without reading ROM or native files.
    if (fs.existsSync(APPROVED_LOCAL_TEMP)) {
      const existing = fs.mkdtempSync(path.join(APPROVED_LOCAL_TEMP, 'vayu-policy-domain-adaptation-reuse-'));
      try {
        result = run(existing);
        assert.equal(result.status, 1); assert.match(result.stderr, /EEXIST/);
        assert.deepEqual(fs.readdirSync(existing), []);
      } finally { fs.rmSync(existing, { recursive: true, force: true }); }
    }
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('cache integrity is rehashed and preserved after an early failure while the exact failure remains primary', async () => {
  const root = fs.mkdtempSync(path.join(tmpdir(), 'policy-domain-cache-guard-'));
  try {
    const a = path.join(root, 'zip-fixture.txt'), b = path.join(root, 'vendor-fixture.txt');
    fs.writeFileSync(a, 'zip-text-fixture'); fs.writeFileSync(b, 'vendor-text-fixture');
    const tracker = createCacheIntegrityTracker(2);
    tracker.register('donor-zip', a, sha256('zip-text-fixture'));
    tracker.register('donor-vendor', b, sha256('vendor-text-fixture'));
    let preserved;
    const exact = new Error('exact inspection failure'); exact.code = 'FIXTURE_INSPECTION_FAILURE';
    await assert.rejects(withCacheIntegrity(tracker, async () => {
      fs.writeFileSync(b, 'changed fixture'); throw exact;
    }, integrity => { preserved = integrity; }), error => {
      assert.equal(error, exact);
      assert.equal(error.cacheIntegrity.allRegisteredInputsRechecked, true);
      assert.equal(error.cacheIntegrity.originalCachesUnchanged, false);
      assert.equal(error.cacheIntegrity.checks.find(check => check.label === 'donor-vendor').unchanged, false);
      return true;
    });
    assert.equal(preserved.checks.length, 2);
    assert.equal(preserved.completeInputSetRegistered, true);
    const incomplete = createCacheIntegrityTracker(2);
    incomplete.register('only-inspected-zip', a, sha256('zip-text-fixture'));
    const partial = await incomplete.recheck();
    assert.equal(partial.allRegisteredInputsRechecked, true);
    assert.equal(partial.completeInputSetRegistered, false);
    assert.equal(partial.originalCachesUnchanged, false);
    fs.unlinkSync(a);
    const absent = await incomplete.recheck();
    assert.equal(absent.checks[0].rechecked, false);
    assert.equal(absent.checks[0].error.code, 'ENOENT');
    const untouched = await createCacheIntegrityTracker(2).recheck();
    assert.equal(untouched.allRegisteredInputsRechecked, false);
    assert.equal(untouched.originalCachesUnchanged, false);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});
