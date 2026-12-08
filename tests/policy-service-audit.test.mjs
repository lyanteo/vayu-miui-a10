import assert from 'node:assert/strict';
import test from 'node:test';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { tmpdir } from 'node:os';
import { gunzipSync } from 'node:zlib';
import {
  FIXED_ROMS, compareServiceDomains, modelPolicyLoad, modelPrecompiledHashes, modelAndroid10ContextDiscovery,
  parseInitConfiguration, parseInitWithEvidence, tokenizeAndroidInit, parseApkManifest, relevantBinaryStrings, parseDebugfsListing,
  requireHostedPolicyRunner, verifyHistory,
} from '../scripts/policy-service-audit.mjs';

function stockManifest() {
  return new Map([
    ['/system/etc/selinux/plat_sepolicy.cil', { text: '(type init)' }],
    ['/system/etc/selinux/mapping/30.0.cil', { text: '' }],
    ['/vendor/etc/selinux/plat_sepolicy_vers.txt', { text: '30.0\n' }],
    ['/vendor/etc/selinux/plat_pub_versioned.cil', { text: '' }],
    ['/vendor/etc/selinux/vendor_sepolicy.cil', { text: '' }],
    ['/system_ext/etc/selinux/system_ext_sepolicy.cil', { text: '(type vendor_vpsservice)' }],
    ['/system_ext/etc/selinux/mapping/30.0.cil', { text: '' }],
    ['/product/etc/selinux/product_sepolicy.cil', { text: '' }],
    ['/product/etc/selinux/mapping/30.0.cil', { text: '' }],
  ]);
}

test('Q loader omits system_ext while R appends it in its actual compiler order', () => {
  const manifest = stockManifest();
  const q = modelPolicyLoad(manifest, 'a10');
  const r = modelPolicyLoad(manifest, 'a11');
  assert.equal(q.branch, 'compile');
  assert.deepEqual(q.fallback.missingRequired, []);
  assert.deepEqual(q.fallback.ignoredSystemExt, ['/system_ext/etc/selinux/system_ext_sepolicy.cil', '/system_ext/etc/selinux/mapping/30.0.cil']);
  assert.deepEqual(r.fallback.orderedCilInputs, [
    '/system/etc/selinux/plat_sepolicy.cil', '/system/etc/selinux/mapping/30.0.cil',
    '/system_ext/etc/selinux/system_ext_sepolicy.cil', '/system_ext/etc/selinux/mapping/30.0.cil',
    '/product/etc/selinux/product_sepolicy.cil', '/product/etc/selinux/mapping/30.0.cil',
    '/vendor/etc/selinux/plat_pub_versioned.cil', '/vendor/etc/selinux/vendor_sepolicy.cil',
  ]);
  assert.equal(q.policyLoadValidated, false);
});

test('Q precompiled hash acceptance cannot validate R system_ext and prefers ODM without retrying vendor', () => {
  const manifest = stockManifest();
  manifest.set('/vendor/etc/selinux/precompiled_sepolicy', {});
  for (const [part, partition] of [['plat', 'system'], ['product', 'product'], ['system_ext', 'system_ext']]) {
    manifest.set(`/${partition}/etc/selinux/${part}_sepolicy_and_mapping.sha256`, { text: `${part}-actual\n` });
    manifest.set(`/vendor/etc/selinux/precompiled_sepolicy.${part}_sepolicy_and_mapping.sha256`, { text: part === 'system_ext' ? 'stale\n' : `${part}-actual\n` });
  }
  assert.equal(modelPolicyLoad(manifest, 'a10').precompiledEligible, true);
  assert.equal(modelPolicyLoad(manifest, 'a11').precompiledEligible, false);
  manifest.set('/odm/etc/selinux/precompiled_sepolicy', {});
  assert.equal(modelPolicyLoad(manifest, 'a10').precompiledEligible, false);
  assert.equal(modelPolicyLoad(manifest, 'a10').precompiled, '/odm/etc/selinux/precompiled_sepolicy');
  manifest.delete('/odm/etc/selinux/precompiled_sepolicy');
  manifest.set('/system/etc/selinux/plat_sepolicy_and_mapping.sha256', { text: '\n' });
  assert.equal(modelPolicyLoad(manifest, 'a10').precompiledEligible, false);
});

test('paired-optional hash source accepts two missing sides and rejects one-sided, empty or mismatched pairs', () => {
  const manifest = stockManifest();
  const precompiled = '/vendor/etc/selinux/precompiled_sepolicy';
  manifest.set(precompiled, {});
  manifest.set('/system/etc/selinux/plat_sepolicy_and_mapping.sha256', { text: 'platform\n' });
  manifest.set(`${precompiled}.plat_sepolicy_and_mapping.sha256`, { text: 'platform\n' });
  // These source versions differ: Q/R require product and R also requires system_ext.
  assert.equal(modelPrecompiledHashes(manifest, 'a10').precompiledEligible, false);
  assert.equal(modelPrecompiledHashes(manifest, 'a11').precompiledEligible, false);
  let result = modelPrecompiledHashes(manifest, 'a12');
  assert.equal(result.precompiledEligible, true);
  assert.equal(result.sourceReference, 'a12-optional-hash-pairs');
  assert.deepEqual(result.hashChecks.filter(item => item.bothAbsent).map(item => item.reason),
    ['both-absent-optional-pair', 'both-absent-optional-pair']);
  for (const [part, partition] of [['product', 'product'], ['system_ext', 'system_ext']]) {
    const actual = `/${partition}/etc/selinux/${part}_sepolicy_and_mapping.sha256`;
    const companion = `${precompiled}.${part}_sepolicy_and_mapping.sha256`;
    manifest.set(actual, { text: 'value\n' });
    assert.equal(modelPrecompiledHashes(manifest, 'a12').precompiledEligible, false);
    manifest.delete(actual); manifest.set(companion, { text: 'value\n' });
    assert.equal(modelPrecompiledHashes(manifest, 'a12').precompiledEligible, false);
    manifest.set(actual, { text: 'value\n' });
    assert.equal(modelPrecompiledHashes(manifest, 'a12').precompiledEligible, true);
    for (const [left, right] of [['\n', '\n'], ['a\n', 'b\n'], ['a\r\n', 'a\n']]) {
      manifest.set(actual, { text: left }); manifest.set(companion, { text: right });
      assert.equal(modelPrecompiledHashes(manifest, 'a12').precompiledEligible, false);
    }
    manifest.delete(actual); manifest.delete(companion);
  }
  assert.equal(modelPrecompiledHashes(manifest, 'a12').precompiledEligible, true);
  assert.equal(modelPrecompiledHashes(manifest, 'a12').actualInitControlFlowProven, false);
});

test('changing a vendor version does not create missing mapping or any policy adaptation', () => {
  const manifest = stockManifest();
  manifest.delete('/system/etc/selinux/mapping/30.0.cil');
  assert.deepEqual(modelPolicyLoad(manifest, 'a10').fallback.missingRequired, ['/system/etc/selinux/mapping/30.0.cil']);
  manifest.set('/vendor/etc/selinux/plat_sepolicy_vers.txt', { text: '29.0\n' });
  assert.deepEqual(modelPolicyLoad(manifest, 'a10').fallback.missingRequired, ['/system/etc/selinux/mapping/29.0.cil']);
  manifest.delete('/system/etc/selinux/plat_sepolicy.cil');
  assert.equal(modelPolicyLoad(manifest, 'a10').branch, 'monolithic');
});

test('incomplete text archives can model the reported version without inventing a ROM version file', () => {
  const manifest = stockManifest();
  manifest.delete('/vendor/etc/selinux/plat_sepolicy_vers.txt');
  const result = modelPolicyLoad(manifest, 'a10', { vendorMappingVersionFromReport: '30.0' });
  assert.equal(result.vendorMappingVersion, '30.0');
  assert.equal(result.mappingVersionSource, 'platform-policy-report');
  assert.equal(result.vendorVersionFileReadProven, false);
  assert.equal(manifest.has('/vendor/etc/selinux/plat_sepolicy_vers.txt'), false);
});

test('Android 10 file, service and seapp readers do not discover stock system_ext contexts', () => {
  const manifest = new Map([
    ['/system/etc/selinux/plat_file_contexts', {}], ['/plat_file_contexts', {}],
    ['/vendor/etc/selinux/nonplat_file_contexts', {}],
    ['/system_ext/etc/selinux/system_ext_file_contexts', {}],
    ['/system_ext/etc/selinux/system_ext_service_contexts', {}],
    ['/system_ext/etc/selinux/system_ext_seapp_contexts', {}],
    ['/odm/etc/selinux/odm_service_contexts', {}],
  ]);
  const result = modelAndroid10ContextDiscovery(manifest);
  assert.equal(result.ignoredSystemExtContexts.length, 3);
  assert.deepEqual(result.classes.find(item => item.kind === 'file').selected,
    ['/system/etc/selinux/plat_file_contexts', '/vendor/etc/selinux/nonplat_file_contexts']);
  assert.deepEqual(result.classes.find(item => item.kind === 'service').selected, []);
  assert.equal(result.runtimeLabelSelectionValidated, false);
});

test('init audit preserves arguments, UID/groups, explicit labels, conditions and duplicate definitions', () => {
  const parsed = parseInitConfiguration('import /vendor/etc/init/${ro.hardware}.rc\n'
    + 'service perfservice /system/bin/perfservice "arg #1" \\\n  "arg two" # comment\n'
    + '    user system\n    group system graphics\n    seclabel u:r:perfservice:s0\n'
    + '    capabilities DAC_OVERRIDE\non property:sys.boot_completed=1\n    start perfservice\n'
    + 'service perfservice /system_ext/bin/perfservice\n    override\n', 'fixture.rc');
  assert.equal(parsed.services.length, 2);
  assert.deepEqual(parsed.services[0].command, ['/system/bin/perfservice', 'arg #1', 'arg two']);
  assert.deepEqual(parsed.services[0].options[1].fields, ['group', 'system', 'graphics']);
  assert.deepEqual(parsed.services[0].options[2].fields, ['seclabel', 'u:r:perfservice:s0']);
  assert.deepEqual(parsed.actions[0].trigger, ['property:sys.boot_completed=1']);
  assert.equal(parsed.imports[0].expanded, false);
  assert.equal(parsed.triggersEvaluated, false);
  assert.throws(() => parseInitConfiguration('service broken\n'), /Malformed/);
  assert.throws(() => parseInitConfiguration('service bad /system/bin/a "unterminated\n'), /Unterminated/);
});

test('Android Q quoted tokens preserve physical newlines and backslashes and retain later source positions', () => {
  const text = 'on boot\n    exec /system/bin/sh -c "echo first\n  echo second\\n"\n'
    + 'service next /system/bin/next\n    user system\n';
  const parsed = parseInitConfiguration(text, '/system/etc/init/multiline.rc');
  assert.deepEqual(parsed.actions[0].commands[0].fields,
    ['exec', '/system/bin/sh', '-c', 'echo first\n  echo second\\n']);
  assert.equal(parsed.actions[0].commands[0].line, 2);
  assert.equal(parsed.actions[0].commands[0].endLine, 3);
  assert.equal(parsed.services[0].line, 4);
  assert.equal(parsed.services[0].options[0].line, 5);
  const crlf = parseInitConfiguration('on boot\r\n    setprop demo "first\r\nsecond"\r\n');
  assert.equal(crlf.actions[0].commands[0].fields[2], 'first\r\nsecond');
});

test('Android Q comments start only between tokens, including after empty quoted spans', () => {
  const parsed = parseInitConfiguration('on boot # comment with "unclosed quote\n'
    + '    setprop demo alpha#beta ""#tail "left#right" # ignored "unterminated\n'
    + '    setprop quoted pre"middle word"post\n');
  assert.deepEqual(parsed.actions[0].commands[0].fields,
    ['setprop', 'demo', 'alpha#beta', '#tail', 'left#right']);
  assert.deepEqual(parsed.actions[0].commands[1].fields, ['setprop', 'quoted', 'premiddle wordpost']);
});

test('Android Q decodes escapes outside quotes and keeps non-delimiter whitespace inside tokens', () => {
  const input = String.raw`on boot
    exec demo a\nb\rc\td \\ \q \# escaped\ space \" "literal\n\r\t" ''`
    + '\n    setprop control alpha\vbeta\fgamma\n';
  const parsed = parseInitConfiguration(input);
  assert.deepEqual(parsed.actions[0].commands[0].fields,
    ['exec', 'demo', 'a\nb\rc\td', '\\', 'q', '#', 'escaped space', '"', 'literal\\n\\r\\t', "''"]);
  assert.equal(parsed.actions[0].commands[1].fields[2], 'alpha\vbeta\fgamma');
});

test('Android Q continuation joins tokens and skips leading spaces/tabs for LF and CRLF', () => {
  const text = 'service demo /system/bin/demo head\\\n \ttail another\\\r\n\t value\n'
    + 'on boot\n    setprop demo ""\n';
  const parsed = parseInitConfiguration(text);
  assert.deepEqual(parsed.services[0].command, ['/system/bin/demo', 'headtail', 'anothervalue']);
  assert.equal(parsed.services[0].line, 1);
  assert.equal(parsed.services[0].endLine, 3);
  assert.equal(parsed.actions[0].line, 4);
  assert.deepEqual(parsed.actions[0].commands[0].fields, ['setprop', 'demo', '']);
  assert.deepEqual([...tokenizeAndroidInit('word\\\rnext')].filter(item => item.type === 'text').map(item => item.value), ['wordnext']);
});

test('invalid init reports the exact source and quoted fragment while preserving input evidence before parsing', () => {
  const evidence = fs.mkdtempSync(path.join(tmpdir(), 'vayu-init-evidence-test-'));
  const filename = '/system/etc/init/broken.rc';
  const text = 'on boot\n    exec /system/bin/sh -c "unfinished\nnext line\n';
  try {
    assert.throws(() => parseInitWithEvidence(text, filename, 'donor', evidence), error => {
      assert.equal(error.code, 'INIT_PARSE_ERROR');
      assert.equal(error.filename, filename);
      assert.equal(error.line, 2);
      assert.equal(error.quoteLine, 2);
      assert.match(error.message, /broken\.rc:2:\d+: Unterminated/);
      assert.match(error.message, /quoted fragment=.*unfinished\\nnext line/);
      return true;
    });
    const index = JSON.parse(fs.readFileSync(path.join(evidence, 'init-source-index.jsonl'), 'utf8').trim());
    assert.equal(index.path, filename);
    assert.equal(gunzipSync(fs.readFileSync(path.join(evidence, index.sourceEvidence))).toString(), text);
    const diagnostic = JSON.parse(fs.readFileSync(path.join(evidence,
      fs.readdirSync(evidence).find(name => name.endsWith('-parse-error.json'))), 'utf8'));
    assert.equal(diagnostic.line, 2);
    assert.equal(diagnostic.sourceEvidence, index.sourceEvidence);
    assert.match(diagnostic.fragment, /^"unfinished\nnext line/);
    assert.throws(() => parseInitConfiguration('service broken\n', filename), /broken\.rc:1:1: Malformed service.*quoted fragment=/);
    assert.throws(() => parseInitConfiguration('on boot\n exec trailing\\', filename), /Unterminated init continuation.*quoted fragment=/);
  } finally { fs.rmSync(evidence, { recursive: true, force: true }); }
});

test('domain comparison retains missing permissions as work, never treats registration names as equivalence', () => {
  const texts = new Map([
    ['donor/platform/plat_sepolicy.cil', '(type vpsservice) (allow vpsservice vendor_vps_service (service_manager (add find))) '
      + '(allow vpsservice gpu_device (chr_file (open ioctl))) (typeattributeset coredomain (vpsservice))'],
    ['vayu/system_ext/system_ext_sepolicy.cil', '(type vendor_vpsservice) (allow vendor_vpsservice vendor_vps_service (service_manager (add find))) '
      + '(neverallow forbidden vendor_vps_service (service_manager (add)))'],
    ['donor/platform/plat_file_contexts', '/system/bin/vpsservice u:object_r:vpsservice_exec:s0\n'],
    ['vayu/system_ext/system_ext_file_contexts', '/system/bin/vpsservice u:object_r:vendor_vpsservice_exec:s0\n'],
  ]);
  const result = compareServiceDomains(texts).find(item => item.id === 'vps');
  assert.deepEqual(result.donorPermissionsAbsentFromStockDirectRules, ['gpu_device:chr_file:ioctl', 'gpu_device:chr_file:open']);
  assert.equal(result.contextEvidence.length, 2);
  assert.equal(result.domainMigrationApplied, false);
  assert.equal(result.implementationCompatibilityProven, false);
  assert.match(result.restrictionEvidence[0], /neverallow forbidden/);
});

test('APK and binary string evidence cannot establish UCE runtime assignment or reached calls', () => {
  const manifest = parseApkManifest('E: manifest (line=1)\n  A: package="com.example.data" (Raw: "com.example.data")\n'
    + '  A: android:sharedUserId(0x0101000b)="android.uid.phone"\n  E: application (line=2)\n'
    + '    A: android:process(0x01010011)=".dataservices"\n');
  assert.equal(manifest.packageName, 'com.example.data');
  assert.equal(manifest.dataservicesLiterals.length, 1);
  assert.equal(manifest.seappAssignmentProven, false);
  assert.equal(manifest.platformSignatureVerified, false);
  const bytes = Buffer.from('not code\0libashmemd_client.so\0openAshmemdFd\0/dev/ashmem\0');
  const strings = relevantBinaryStrings(bytes);
  assert.equal(strings.matches.length, 3);
  assert.equal(strings.matches[0].offset, 9);
  assert.equal(strings.controlFlowProven, false);
  assert.equal(relevantBinaryStrings(Buffer.from('no known markers')).absenceProvesUnused, false);
});

test('image listing records symlinks for omission and rejects unsafe names', () => {
  const entries = parseDebugfsListing('/2/040755/0/0/.//\n/3/100755/0/2000/perfservice/1234/\n/4/120777/0/0/init/16/\n');
  assert.equal(entries.length, 2);
  assert.equal(entries[0].type, 0x8000);
  assert.equal(entries[1].type, 0xa000);
  assert.throws(() => parseDebugfsListing('/3/100755/0/0/a"b/1/\n'), /Unsupported/);
  assert.throws(() => parseDebugfsListing('/bad/row/\n'), /Unrecognized/);
});

test('actual extraction rejects phones/self-hosted runners and provenance drift fails closed', () => {
  assert.throws(() => requireHostedPolicyRunner({ GITHUB_ACTIONS: 'true' }, 'android'), /restricted/);
  assert.throws(() => requireHostedPolicyRunner({ GITHUB_ACTIONS: 'true', RUNNER_OS: 'Linux', RUNNER_ENVIRONMENT: 'self-hosted' }, 'linux'), /restricted/);
  requireHostedPolicyRunner({ GITHUB_ACTIONS: 'true', RUNNER_OS: 'Linux', RUNNER_ENVIRONMENT: 'github-hosted' }, 'linux');
  const source = Object.entries(FIXED_ROMS).map(([role, rom]) => ({ role, ...rom }));
  const platform = { source, vendorMappingVersion: '30.0', stockVayuCompiled: true };
  const candidate = { source, neverallowConflictChecks: 16, conflictingCandidateAllows: 8,
    neverallowConflicts: Array.from({ length: 16 }, (_, index) => ({ allow: `allow-${index % 8}` })), neverallowStatementsInStock: 5350,
    neverallowChecks: [{ name: 'stock', compiled: true }, { name: 'candidate', compiled: false }] };
  assert.equal(verifyHistory(platform, candidate).retainedUnchanged, true);
  assert.throws(() => verifyHistory(platform, { ...candidate, neverallowConflictChecks: 0 }), /Historical/);
  assert.throws(() => verifyHistory(platform, { ...candidate, source: source.map(rom => ({ ...rom, md5: 'changed' })) }), /Fixed source/);
});
