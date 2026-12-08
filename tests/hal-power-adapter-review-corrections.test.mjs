import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { tmpdir } from 'node:os';
import { pathToFileURL, fileURLToPath } from 'node:url';
import { createHash } from 'node:crypto';
import { syntheticPowerElf } from './hal-power-adapter-elf-fixtures.mjs';
import { strictPowerClosure, powerElfEvidence, validPowerEvidence, parsePowerBinary,
  crossCheckPowerGnu, explainPowerStaticGaps } from '../scripts/hal-power-adapter-elf.mjs';
import { reviewedHelpers, reviewedImportClosure, verifyReviewedHelpers,
  captureReviewedHelpers } from '../scripts/hal-power-adapter-reviewed-helpers.mjs';
import { InputLedger } from '../scripts/hal-power-adapter-cross-build.mjs';
import { runDiagnostic } from '../scripts/hal-power-adapter-runner.mjs';

const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const evidence = (name, options = {}) => {
  const fixture = syntheticPowerElf({ soname: options.rel ? null : name, ...options });
  return { path: options.rel ? `object:${name}` : name, name, ...powerElfEvidence(fixture.bytes, fixture.text, { table: fixture.table }) };
};
const staticCase = (arch, definitions, { request = {}, finalDefinitions = [{ name: 'state', type: 'OBJECT', size: 8, visibility: 'HIDDEN', binding: 'LOCAL' }] } = {}) => {
  const object = evidence('android.o', { arch, rel: true, requests: [{ name: 'state', type: 'OBJECT', size: 8, ...request }] });
  const symbols = evidence('crt.o', { arch, rel: true, definitions });
  const finalSource = syntheticPowerElf({ arch, dualTables: true, definitions: finalDefinitions });
  const finalSymbols = powerElfEvidence(finalSource.bytes, finalSource.text, { table: '.symtab' });
  const finalElf = powerElfEvidence(finalSource.bytes, finalSource.text);
  const audit = strictPowerClosure([object], []);
  const input = { member: 'crt.o', verified: true, abi: object.abi, sha256: symbols.binarySha256, symbols };
  const options = { abi: object.abi, linkPassed: true, inputs: [input], finalSymbols, finalElf, finalImports: finalElf.allVersionedImports };
  return { object, symbols, finalSource, finalSymbols, finalElf, input, audit, options };
};

test('review request-visibility: eight strong/weak HIDDEN/INTERNAL DSO substitutions reject on both ABIs', () => {
  let rejected = 0;
  for (const arch of ['arm', 'arm64']) for (const binding of ['GLOBAL', 'WEAK']) for (const visibility of ['HIDDEN', 'INTERNAL']) {
    const root = evidence('power.so', { arch, needed: ['required.so'], requests: [{ name: 'call', type: 'FUNC', binding, visibility }] });
    const provider = evidence('required.so', { arch, definitions: [{ name: 'call', type: 'FUNC' }] });
    const audit = strictPowerClosure([root], [provider]);
    assert.equal(audit.passed, false); assert.equal(audit.resolutions.length, 0);
    assert.equal(audit.symbolGaps[0].visibility, visibility); ++rejected;
  }
  assert.equal(rejected, 8);
});

test('hidden/internal REL requests resolve only within their actual link group, with exact final gate retained', () => {
  for (const arch of ['arm', 'arm64']) for (const binding of ['GLOBAL', 'WEAK']) for (const visibility of ['HIDDEN', 'INTERNAL']) {
    const object = evidence('android.o', { arch, rel: true, requests: [{ name: 'call', type: 'FUNC', binding, visibility }] });
    const input = evidence('core.o', { arch, rel: true, definitions: [{ name: 'call', type: 'FUNC', visibility }] });
    const dso = evidence('required.so', { arch, definitions: [{ name: 'call', type: 'FUNC' }] });
    assert.equal(strictPowerClosure([object], [dso], { linkNeeded: ['required.so'] }).passed, false);
    assert.equal(strictPowerClosure([object, input], [dso], { linkNeeded: ['required.so'] }).passed, true);
    assert.equal(strictPowerClosure([object], [dso, { ...input, name: 'other.so', soname: 'other.so' }], { linkNeeded: ['required.so'] }).passed, false);
    const control = staticCase(arch, [{ name: 'state', type: 'OBJECT', size: 8, visibility }], { request: { binding, visibility } });
    assert.equal(explainPowerStaticGaps(control.audit, control.options).passed, true);
    assert.equal(explainPowerStaticGaps(control.audit, { ...control.options, finalElf: { ...control.finalElf, binarySha256: '0'.repeat(64) } }).passed, false);
  }
});

test('review static proof: explicitly versioned defaults and duplicate same-input definitions reject without normalization', () => {
  for (const arch of ['arm', 'arm64']) for (const definitions of [
    [{ name: 'state', type: 'OBJECT', size: 8, version: 'V1', default: true }],
    [{ name: 'state', type: 'OBJECT', size: 8 }, { name: 'state', type: 'OBJECT', size: 8 }],
  ]) {
    const control = staticCase(arch, definitions);
    const result = explainPowerStaticGaps(control.audit, control.options);
    assert.equal(result.passed, false); assert.equal(result.explained.length, 0);
    assert.equal(control.finalSymbols.binarySha256, control.finalElf.binarySha256);
  }
});

test('static provenance and individual definition uniqueness remain necessary for strong and weak obligations', () => {
  for (const arch of ['arm', 'arm64']) for (const binding of ['GLOBAL', 'WEAK']) {
    const control = staticCase(arch, [{ name: 'state', type: 'OBJECT', size: 8, binding }], { request: { binding } });
    const positive = explainPowerStaticGaps(control.audit, control.options);
    assert.equal(positive.passed, true); assert.equal(positive.explained[0].inputDefinition.binding, binding);
    for (const override of [{ sha256: '0'.repeat(64) }, { member: '' }, { verified: false }, { abi: 'ELF64-machine62' }]) {
      assert.equal(explainPowerStaticGaps(control.audit, { ...control.options, inputs: [{ ...control.input, ...override }] }).passed, false);
    }
    const duplicateFinal = staticCase(arch, [{ name: 'state', type: 'OBJECT', size: 8 }], {
      finalDefinitions: [{ name: 'state', type: 'OBJECT', size: 8 }, { name: 'state', type: 'OBJECT', size: 8 }],
    });
    assert.equal(explainPowerStaticGaps(duplicateFinal.audit, duplicateFinal.options).passed, false);
    const localInput = staticCase(arch, [{ name: 'state', type: 'OBJECT', size: 8, binding: 'LOCAL' }]);
    assert.equal(explainPowerStaticGaps(localInput.audit, localInput.options).passed, false);
    assert.equal(explainPowerStaticGaps(control.audit, { ...control.options, finalImports: [{ name: 'invented' }] }).passed, false);
  }
});

test('review raw/GNU version associations reject duplicate-string-table links even when all names match', () => {
  for (const arch of ['arm', 'arm64']) for (const role of ['needs', 'definition']) {
    const fixture = syntheticPowerElf({ arch, soname: 'power.so', needed: role === 'needs' ? ['required.so'] : [],
      requests: role === 'needs' ? [{ name: 'call', type: 'FUNC', version: 'V1', provider: 'required.so' }] : [],
      definitions: role === 'definition' ? [{ name: 'call', type: 'FUNC', version: 'V1' }] : [] });
    const wide = arch === 'arm64', oldCount = fixture.sections.length;
    const bytes = Buffer.alloc(fixture.bytes.length + fixture.shsize); fixture.bytes.copy(bytes);
    const stringsHeader = fixture.shoff + 2 * fixture.shsize;
    bytes.copy(bytes, fixture.shoff + oldCount * fixture.shsize, stringsHeader, stringsHeader + fixture.shsize);
    bytes.writeUInt16LE(oldCount + 1, wide ? 60 : 48);
    const version = fixture.sections.findIndex(item => item.name === (role === 'needs' ? '.gnu.version_r' : '.gnu.version_d'));
    bytes.writeUInt32LE(oldCount, fixture.shoff + version * fixture.shsize + (wide ? 40 : 24));
    assert.throws(() => powerElfEvidence(bytes, fixture.text), /section association/);
    // Also preserve the section count: replace the unrelated .data header by a
    // duplicate string table. Count-only validation cannot catch this fixture.
    const sameCount = Buffer.from(fixture.bytes);
    sameCount.copy(sameCount, fixture.shoff + 5 * fixture.shsize, stringsHeader, stringsHeader + fixture.shsize);
    sameCount.writeUInt32LE(5, fixture.shoff + version * fixture.shsize + (wide ? 40 : 24));
    assert.throws(() => powerElfEvidence(sameCount, fixture.text), /section association/);
  }
});

test('complete version associations include unused tables/records, counts, offsets, links and sealed metadata', () => {
  for (const arch of ['arm', 'arm64']) {
    const fixture = syntheticPowerElf({ arch, soname: 'power.so', needed: ['a.so', 'b.so'],
      requests: [{ name: 'a', type: 'FUNC', version: 'V1', provider: 'a.so' }, { name: 'b', type: 'FUNC', version: 'V2', provider: 'b.so' }],
      definitions: [{ name: 'entry', type: 'FUNC', version: 'V3', parents: ['BASE'] }] });
    const parsed = powerElfEvidence(fixture.bytes, fixture.text);
    assert.equal(validPowerEvidence(parsed), true); assert.equal(parsed.versionTables.needGroups.length, 2);
    const mutations = [
      text => text.replace('Link: 2 (.dynstr)', 'Link: 5 (.dynstr)'),
      text => text.replace(/Offset: 0x[0-9a-f]+ Link: 2/, 'Offset: 0x0 Link: 2'),
      text => text.replace('0x10: Name: V1', '0x11: Name: V1'),
      text => text.replace('Cnt: 2 Name: V3', 'Cnt: 1 Name: V3'),
      text => text.replace('0x1c: Parent 1:', '0x1d: Parent 1:'),
      text => text.replace('File: b.so', 'File: a.so'),
    ];
    for (const mutate of mutations) {
      const text = mutate(fixture.text);
      assert.notEqual(text, fixture.text, 'each association control must alter its intended evidence');
      assert.throws(() => crossCheckPowerGnu(parsePowerBinary(fixture.bytes), text));
    }
    const changed = { ...parsed, versionTables: { ...parsed.versionTables, needs: { ...parsed.versionTables.needs, link: 99 } } };
    assert.equal(validPowerEvidence(changed), false);
    // Unused VERNEED records still must be compared; move the symbol to a
    // reserved global index without altering the retained version tables.
    const bytes = Buffer.from(fixture.bytes), versym = fixture.sections.find(item => item.name === '.gnu.version');
    bytes.writeUInt16LE(1, versym.offset + 2);
    const text = fixture.text.replace('a@V1 (2)', 'a').replace('2 (V1)', '1 (*global*)');
    const unused = powerElfEvidence(bytes, text);
    assert.equal(unused.versionNeeds.length, 2);
    assert.throws(() => powerElfEvidence(bytes, text.replace('Name: V1', 'Name: WRONG')));
    const unusedDefinitionBytes = Buffer.from(fixture.bytes);
    unusedDefinitionBytes.writeUInt16LE(1, versym.offset + 6);
    const unusedDefinitionText = fixture.text.replace('entry@@V3', 'entry').replace('4 (V3)', '1 (*global*)');
    const unusedDefinition = powerElfEvidence(unusedDefinitionBytes, unusedDefinitionText);
    assert.equal(unusedDefinition.versionDefinitions.length, 1);
    assert.throws(() => powerElfEvidence(unusedDefinitionBytes, unusedDefinitionText.replace('Name: V3', 'Name: WRONG')));
  }
});

test('all evaluated project helper imports are hash-bound and captured again in the hosted ledger', async () => {
  const evidence = verifyReviewedHelpers(), calls = [];
  assert.equal(evidence.length, 7);
  assert.equal(reviewedHelpers['stream-ota.mjs'], 'aef2e654f6847b0b54a4bf36a60e2e47942f8fd25b0d5169067c5f9421de124d');
  for (const [member, dependencies] of Object.entries(reviewedImportClosure)) {
    const text = fs.readFileSync(path.join(project, 'scripts', member), 'utf8');
    const actual = [...text.matchAll(/\bfrom\s+['"]([^'"]+)['"]|\bimport\s*\(\s*['"]([^'"]+)['"]\s*\)|\bimport\s+['"]([^'"]+)['"]/g)]
      .map(match => match[1] ?? match[2] ?? match[3]).filter(item => !item.startsWith('node:')).map(item => item.replace(/^\.\//, ''));
    assert.deepEqual([...new Set(actual)].sort(), [...dependencies].sort(), member);
    assert.ok(dependencies.every(item => Object.hasOwn(reviewedHelpers, item)));
  }
  await captureReviewedHelpers({ capture: async (filename, expected) => { calls.push({ filename, expected }); } });
  assert.equal(calls.length, 7); assert.ok(calls.some(item => item.filename.endsWith('/stream-ota.mjs') && item.expected === reviewedHelpers['stream-ota.mjs']));
});

test('early source failure retains every evaluated helper hash in the real final ledger before any build', async () => {
  const directory = fs.mkdtempSync(path.join(tmpdir(), 'hal-power-adapter-ledger-'));
  try {
    const ledger = new InputLedger(); let nativeCalls = 0;
    const result = await runDiagnostic({ reports: directory, guard: () => {}, prepare: () => {}, ledger,
      sources: async () => { throw new Error('text fixture stops before build'); },
      host: async () => { ++nativeCalls; throw new Error('host must not run'); },
      android: async () => { ++nativeCalls; throw new Error('Android must not run'); },
      makeWork: () => { throw new Error('work must not be created'); },
    });
    assert.equal(result.passed, false); assert.equal(nativeCalls, 0);
    assert.equal(result.report.sourceInputsUnchanged, true);
    assert.equal(result.report.reviewedHelperImportClosure.length, 7);
    const rows = result.report.inputIntegrity.results;
    for (const [member, expected] of Object.entries(reviewedHelpers)) {
      const matches = rows.filter(row => row.filename === path.join(project, 'scripts', member));
      assert.equal(matches.length, 1); assert.equal(matches[0].sha256, expected);
      assert.equal(matches[0].actualSha256, expected); assert.equal(matches[0].unchanged, true);
    }
    assert.equal(result.report.readyToPackage, false); assert.equal(result.report.deviceBootTested, false);
  } finally { fs.rmSync(directory, { recursive: true, force: true }); }
});

test('unbound transitive marker cannot evaluate before the operational guard in a fresh isolated import', async () => {
  const directory = fs.mkdtempSync(path.join(tmpdir(), 'hal-power-adapter-import-'));
  try {
    const scripts = path.join(directory, 'scripts'); fs.mkdirSync(scripts);
    for (const member of ['hal-power-adapter-reviewed-helpers.mjs', ...Object.keys(reviewedHelpers)]) {
      fs.copyFileSync(path.join(project, 'scripts', member), path.join(scripts, member));
    }
    const marker = '__powerCorrectedTransitiveMarker';
    fs.appendFileSync(path.join(scripts, 'stream-ota.mjs'), `\nglobalThis.${marker} = true;\n`);
    await assert.rejects(import(pathToFileURL(path.join(scripts, 'hal-power-adapter-reviewed-helpers.mjs')).href), /independent review of changed helper bytes: stream-ota/);
    assert.equal(Object.hasOwn(globalThis, marker), false);
    assert.equal(createHash('sha256').update(fs.readFileSync(path.join(project, 'scripts/stream-ota.mjs'))).digest('hex'), reviewedHelpers['stream-ota.mjs']);
  } finally { fs.rmSync(directory, { recursive: true, force: true }); }
});
