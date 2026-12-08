import assert from 'node:assert/strict';
import test from 'node:test';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { tmpdir } from 'node:os';
import { PATCHED_SHA256, SOURCES } from '../compat/selinux-system-ext-backport/pins.mjs';
import { replacements } from '../compat/selinux-system-ext-backport/patches.mjs';
import {
  AUDIT_BASIS, CONTROL_CASES, NDK_REVISION, PATCH_IDS, SELECTED_REPOSITORY,
  auditBasis, buildBlockers, confinedPath, controlSlices, parseOptions, patchSource, readiness, readSmall,
  referenceChecks, renderControls, requireHosted, replaceExactly, section, sha256, sourceFunction,
  validatePaths, verifyControlOutput, verifyPatchedSource,
} from '../scripts/selinux-system-ext-backport.mjs';

test('source pins and reviewed patch checksums remain frozen', () => {
  assert.equal(NDK_REVISION, '27.2.12479018');
  assert.deepEqual(PATCH_IDS, ['q-init', 'q-property-service', 'q-platform', 'q-services']);
  assert.deepEqual(Object.keys(PATCHED_SHA256), PATCH_IDS);
  assert.deepEqual(PATCHED_SHA256, {
    'q-init': '41f1e65e53618296b0c3a2b731d2e671cc82a31d5f225b27a2f70d7bcea93743',
    'q-property-service': 'ce4624b70cb8a6670772735dbfbb0e73002c96b2c5349fb475caf0d41d114e04',
    'q-platform': 'cfc967171209ef3519f2ed006a17b3b26aa7e6e1a0983fd9531c87c34db45308',
    'q-services': 'f3f3cab2edb6a8dc9811737a0695d9f7d4df37580b08293072186d9243b5fe4c',
  });
  assert.equal(SOURCES.length, 18);
  assert.equal(new Set(SOURCES.map(item => item.id)).size, SOURCES.length);
  assert.ok(SOURCES.every(item => /^[0-9a-f]{64}$/.test(item.sha256)));
  assert.deepEqual(replacements('q-init').map(item => item.name), [
    'read-system-ext-hash', 'read-system-ext-precompiled-companion', 'compare-system-ext-hash',
    'optional-system-ext-cil-and-mapping', 'append-system-ext-before-product',
  ]);
  assert.deepEqual(replacements('q-property-service').map(item => item.name), [
    'serialized-property-partition-reader', 'serialized-property-root-reader',
  ]);
});

test('source drift and ambiguous anchors fail closed', () => {
  assert.throws(() => patchSource('q-init', Buffer.from('modified upstream source')), /Source checksum drift/);
  assert.throws(() => verifyPatchedSource('q-init', 'changed patched source'), /Patched checksum drift/);
  assert.throws(() => auditBasis(Buffer.from('changed completed audit')), /Completed audit checksum drift/);
  assert.throws(() => replaceExactly('x x', 'x', 'y', 'duplicate'), /ambiguity/);
  assert.throws(() => replaceExactly('x', '', 'y', 'empty'), /ambiguity/);
  assert.throws(() => section('a\na\nb', 'a\n', 'b'), /section drift/);
  assert.throws(() => sourceFunction('void f() {}\nvoid f() {}', 'void f()'), /Function signature drift/);
  assert.equal(sourceFunction('void f() { const char* x = "}"; /* { */ }', 'void f()'),
    'void f() { const char* x = "}"; /* { */ }');
  assert.throws(() => sourceFunction('void f() { /* } */', 'void f()'), /Unterminated/);
  assert.throws(() => replacements('unreviewed-source'), /No source patch recipe/);
});

test('host controls expose only the actual bounded test cases', () => {
  assert.deepEqual(CONTROL_CASES, [
    'precompiled-required-hashes', 'precompiled-odm-precedence', 'cil-independent-optionals',
    'cil-existing-vendor-branches', 'file', 'property', 'service', 'hwservice', 'seapp',
    'context-open-error', 'serialized-property-path-order', 'serialized-property-errors',
  ]);
  const output = CONTROL_CASES.map(name => `SOURCE_CONTROL_PASS ${name}`).join('\n')
    + '\nSOURCE_CONTROLS_COMPLETE 1\n';
  assert.equal(verifyControlOutput(output, 1), true);
  assert.equal(verifyControlOutput(output.replace('serialized-property-errors', 'fake'), 1), false);
  assert.equal(verifyControlOutput(output, 0), false);
  assert.equal(verifyControlOutput(`unexpected warning\n${output}`, 1), false);
});

test('host guard accepts only the selected GitHub hosted Linux repository', () => {
  const good = { RUNNER_OS: 'Linux', GITHUB_ACTIONS: 'true', RUNNER_ENVIRONMENT: 'github-hosted',
    GITHUB_REPOSITORY: SELECTED_REPOSITORY };
  assert.doesNotThrow(() => requireHosted(good, 'linux'));
  for (const bad of [
    { ...good, GITHUB_REPOSITORY: 'fork/example' },
    { ...good, RUNNER_ENVIRONMENT: 'self-hosted' },
    { ...good, RUNNER_OS: 'Windows' },
    { ...good, GITHUB_ACTIONS: 'false' },
  ]) assert.throws(() => requireHosted(bad, 'linux'), /GitHub-hosted Linux/);
});

test('output and input paths stay under approved temporary storage and reject symlinks', () => {
  const root = fs.mkdtempSync(path.join(tmpdir(), 'vayu-selinux-system-ext-'));
  try {
    const output = path.join(root, 'output');
    assert.equal(confinedPath(output, root, { fresh: true }), output);
    fs.mkdirSync(output);
    assert.throws(() => confinedPath(output, root, { fresh: true }), /already exists/);
    assert.throws(() => confinedPath(path.join(root, '..', 'escape'), root), /strictly inside/);
    fs.symlinkSync(root, path.join(root, 'link'), 'dir');
    assert.throws(() => confinedPath(path.join(root, 'link', 'file'), root), /Symlink component/);
    const env = { RUNNER_OS: 'Linux', GITHUB_ACTIONS: 'true', RUNNER_ENVIRONMENT: 'github-hosted',
      GITHUB_REPOSITORY: SELECTED_REPOSITORY, RUNNER_TEMP: root };
    assert.deepEqual(validatePaths({ prepareOnly: false, out: path.join(root, 'new-output') }, env, 'linux'), {
      root, out: path.join(root, 'new-output'), sourceDirectory: undefined, auditReport: undefined,
    });
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('option parsing requires an explicit output and rejects unknown or duplicate flags', () => {
  assert.deepEqual(parseOptions(['--prepare-only', '--out', '/tmp/out']), {
    prepareOnly: true, out: path.resolve('/tmp/out'),
  });
  assert.throws(() => parseOptions([]), /--out is required/);
  assert.throws(() => parseOptions(['--out', '/tmp/out', '--unknown', 'x']), /Unknown option/);
  assert.throws(() => parseOptions(['--out', '/tmp/out', '--out', '/tmp/other']), /Duplicate option/);
  assert.throws(() => parseOptions(['--out', '--prepare-only']), /Missing value/);
});

test('bounded source reader rejects symlinks, oversized inputs and non-file nodes', () => {
  const root = fs.mkdtempSync(path.join(tmpdir(), 'vayu-selinux-source-read-'));
  try {
    const file = path.join(root, 'source.txt'); fs.writeFileSync(file, 'source');
    assert.equal(readSmall(file, 6).toString(), 'source');
    assert.throws(() => readSmall(file, 5), /bounded regular/);
    fs.symlinkSync(file, path.join(root, 'alias'));
    assert.throws(() => readSmall(path.join(root, 'alias'), 20), /bounded regular/);
    assert.throws(() => readSmall(root, 20), /bounded regular/);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('blocker classification preserves precise compiler and header evidence', () => {
  const blockers = buildBlockers([
    { sourceID: 'q-init', abi: 'arm64-v8a', passed: false, missingHeaders: ['android-base/file.h'], error: null, exit: 1, signal: null, log: 'q-init.txt' },
    { sourceID: 'q-services', abi: 'armeabi-v7a', passed: false, missingHeaders: [], error: 'ENOENT', exit: null, signal: null, log: 'q-services.txt' },
    { sourceID: 'q-platform', abi: 'arm64-v8a', passed: false, missingHeaders: [], error: null, exit: 1, signal: null, log: 'q-platform.txt' },
  ]);
  assert.deepEqual(blockers.map(item => item.kind), [
    'missing-android-platform-headers', 'compiler-or-toolchain-unavailable', 'actual-source-compile-failed',
  ]);
  assert.deepEqual(blockers[0].missingHeaders, ['android-base/file.h']);
  assert.equal(blockers[1].error, 'ENOENT');
});

test('readiness remains closed for integration, strict policy, and device gates', () => {
  const state = readiness();
  assert.ok(Object.entries(state).every(([, value]) => value === false));
});

test('completed policy-service audit basis is checksum-pinned when supplied', { skip: !process.env.SELINUX_SYSTEM_EXT_AUDIT_REPORT }, () => {
  const bytes = fs.readFileSync(process.env.SELINUX_SYSTEM_EXT_AUDIT_REPORT);
  const basis = auditBasis(bytes);
  assert.deepEqual(basis, {
    ...AUDIT_BASIS, checksumVerifiedThisRun: true,
    ignoredSystemExtContexts: [
      '/system_ext/etc/selinux/system_ext_file_contexts',
      '/system_ext/etc/selinux/system_ext_hwservice_contexts',
      '/system_ext/etc/selinux/system_ext_property_contexts',
      '/system_ext/etc/selinux/system_ext_seapp_contexts',
      '/system_ext/etc/selinux/system_ext_service_contexts',
    ],
    policySourceChecks: [
      { path: 'vayu/system_ext/system_ext_sepolicy.cil', sha256: '90e0f49c9ac3075889be5c178c05a717dbea9c680383f3f014027137cd9e4f4b', actualRomBytesMatched: true },
      { path: 'vayu/system_ext/mapping/30.0.cil', sha256: '4da6c1e3cdfae502600c03ecf7b4cb72a05268cf5460265a64315da5d8f7e312', actualRomBytesMatched: true },
    ],
    actualMiuiControlFlowProven: false, newStrictPolicyGate: false,
  });
  assert.equal(sha256(bytes), AUDIT_BASIS.sha256);
});

test('actual pinned source directory is patchable when supplied', { skip: !process.env.SELINUX_SYSTEM_EXT_SOURCE_DIR }, async () => {
  const { obtainSources, patchSource } = await import('../scripts/selinux-system-ext-backport.mjs');
  const input = await obtainSources(process.env.SELINUX_SYSTEM_EXT_SOURCE_DIR);
  const patched = new Map(input);
  for (const id of PATCH_IDS) {
    const result = patchSource(id, input.get(id));
    assert.equal(result.sha256, PATCHED_SHA256[id]);
    patched.set(id, result.bytes);
    assert.throws(() => patchSource(id, Buffer.concat([input.get(id), Buffer.from('\n')])), /Source checksum drift/);
    assert.throws(() => patchSource(id, result.bytes), /Source checksum drift/);
    assert.throws(() => verifyPatchedSource(id, Buffer.concat([result.bytes, Buffer.from('\n')])), /Patched checksum drift/);
  }
  assert.equal(referenceChecks(patched, input).length, 5);
  const drifted = new Map(patched);
  drifted.set('q-init', Buffer.from(patched.get('q-init').toString().replace('actual_system_ext_id.empty()', 'false')));
  assert.throws(() => referenceChecks(drifted, input), /function comparison differs/);

  const slices = controlSlices(patched);
  assert.equal(slices.FIND, sourceFunction(patched.get('q-init').toString(), 'bool FindPrecompiledSplitPolicy(std::string* file)'));
  assert.match(slices.CIL, /system_ext_mapping_file/);
  assert.match(slices.PROPERTY, /LoadPropertyInfoFromFile\("\/system_ext_property_contexts"/);
  const template = fs.readFileSync(new URL('../compat/selinux-system-ext-backport/source-controls.cpp.in', import.meta.url), 'utf8');
  const rendered = renderControls(patched, template);
  assert.equal(rendered.slices.length, 8);
  assert.ok(!rendered.rendered.includes('@@'));
  assert.throws(() => renderControls(patched, `${template}\n@@UNHANDLED@@`), /Unfilled/);
  assert.throws(() => renderControls(patched, template.replace('@@FIND@@', 'missing marker')), /anchor drift/);
});
