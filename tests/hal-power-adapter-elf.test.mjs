import test from 'node:test';
import assert from 'node:assert/strict';
import { syntheticPowerElf } from './hal-power-adapter-elf-fixtures.mjs';
import { powerElfEvidence, parsePowerBinary, crossCheckPowerGnu, validPowerEvidence,
  powerDefinitionMatch, explainPowerStaticGaps } from '../scripts/hal-power-adapter-elf.mjs';
import { strictClosure } from '../scripts/hal-power-adapter-cross-build.mjs';

const evidence = (name, options = {}) => {
  const source = syntheticPowerElf({ soname: options.rel ? null : name, ...options });
  return { path: options.rel ? `object:${name}` : name, name, sha256: 'synthetic-only', ...powerElfEvidence(source.bytes, source.text, { table: source.table }) };
};
const request = weak => ({ name: 'state', type: 'OBJECT', size: 8, binding: weak ? 'WEAK' : 'GLOBAL', version: 'V1', provider: 'required.so' });

test('Power binary and GNU evidence retain exact binding, kind, data size, named provider and hidden/default state on both ABIs', () => {
  for (const arch of ['arm', 'arm64']) for (const weak of [false, true]) {
    const root = evidence('power.so', { arch, needed: ['required.so'], requests: [request(weak)] });
    const provider = evidence('required.so', { arch, definitions: [{ name: 'state', type: 'OBJECT', size: 8, version: 'V1' }] });
    const audit = strictClosure([root], [provider]);
    assert.equal(audit.passed, true); assert.equal(validPowerEvidence(root), true);
    assert.equal(root.allVersionedImports[0].type, 'OBJECT'); assert.equal(root.allVersionedImports[0].size, 8);
    assert.equal(root.allVersionedImports[0].weak, weak); assert.equal(root.allVersionedImports[0].versionProvider, 'required.so');
    assert.equal(root.allVersionedImports[0].versionSource, 'verneed'); assert.equal(provider.versionedExports[0].default, true);
    assert.equal(audit.resolutions[0].providerSoname, 'required.so'); assert.equal(audit.powerStrictEvidence, 1);
  }
});

test('all six independent Power reproductions now reject at the production evidence/closure boundary', () => {
  for (const arch of ['arm', 'arm64']) for (const weak of [false, true]) for (const scenario of ['object-to-function', 'object-size-mismatch', 'wrong-named-provider']) {
    const root = evidence('power.so', { arch, needed: scenario === 'wrong-named-provider' ? ['required.so', 'other.so'] : ['required.so'], requests: [request(weak)] });
    const definition = { name: 'state', type: scenario === 'object-to-function' ? 'FUNC' : 'OBJECT', size: scenario === 'wrong-named-provider' ? 8 : 4, version: 'V1' };
    const providers = scenario === 'wrong-named-provider'
      ? [evidence('required.so', { arch }), evidence('other.so', { arch, definitions: [definition] })]
      : [evidence('required.so', { arch, definitions: [definition] })];
    const audit = strictClosure([root], providers);
    assert.equal(audit.passed, false, `${scenario} weak=${weak}`);
    assert.equal(audit.symbolGaps.length, 1); assert.equal(audit.symbolGaps[0].binding, weak ? 'WEAK' : 'GLOBAL');
    assert.equal(audit.symbolGaps[0].versionProvider, 'required.so'); assert.equal(audit.resolutions.length, 0);
  }
});

test('self-named GNU ABS version labels need independent versym/VERDEF proof and exact binary string offsets', () => {
  const source = syntheticPowerElf({ soname: 'required.so', definitions: [{ name: 'V1', type: 'OBJECT', size: 0, sectionIndex: 0xfff1, version: 'V1' }] });
  const text = source.text.replace('V1@@V1', 'V1');
  assert.equal(powerElfEvidence(source.bytes, text).versionedExports[0].version, 'V1');
  for (const replacement of [syntheticPowerElf({ soname: 'required.so', definitions: [{ name: 'V1', type: 'OBJECT', size: 8, sectionIndex: 0xfff1, version: 'V1' }] }),
    syntheticPowerElf({ soname: 'required.so', definitions: [{ name: 'V1', type: 'OBJECT', size: 0, sectionIndex: 5, version: 'V1' }] })]) {
    assert.throws(() => powerElfEvidence(replacement.bytes, replacement.text.replace('V1@@V1', 'V1')), /omitted version-label/);
  }
  assert.throws(() => powerElfEvidence(source.bytes, text.slice(0, text.indexOf('Version definition section'))), /Power strict ELF evidence rejected/);
});

test('TLS and OBJECT require applicable nonzero size equality; function code lengths are not layout equivalence', () => {
  for (const type of ['OBJECT', 'TLS']) for (const weak of [false, true]) {
    const root = evidence('power.so', { needed: ['required.so'], requests: [{ ...request(weak), type }] });
    for (const size of [0, 4, 16]) assert.equal(strictClosure([root], [evidence('required.so', { definitions: [{ name: 'state', type, size, version: 'V1' }] })]).passed, false);
    const missing = evidence('power.so', { needed: ['required.so'], requests: [{ ...request(weak), type, size: 0 }] });
    assert.equal(strictClosure([missing], [evidence('required.so', { definitions: [{ name: 'state', type, size: 8, version: 'V1' }] })]).passed, false);
  }
  const root = evidence('power.so', { needed: ['required.so'], requests: [{ name: 'call', type: 'FUNC', size: 8 }] });
  assert.equal(strictClosure([root], [evidence('required.so', { definitions: [{ name: 'call', type: 'FUNC', size: 128 }] })]).passed, true);
  const untyped = evidence('power.so', { needed: ['required.so'], requests: [{ name: 'call', type: 'NOTYPE', size: 0 }] });
  assert.equal(strictClosure([untyped], [evidence('required.so', { definitions: [{ name: 'call', type: 'FUNC' }] })]).passed, false);
});

test('named providers cannot be borrowed from a sibling, indirect-only declaration or another ABI', () => {
  const root = evidence('power.so', { needed: ['required.so', 'bridge.so'], requests: [request(false)] });
  const required = evidence('required.so');
  const other = evidence('other.so', { definitions: [{ name: 'state', type: 'OBJECT', size: 8, version: 'V1' }] });
  const bridge = evidence('bridge.so', { needed: ['other.so'] });
  assert.equal(strictClosure([root], [required, bridge, other]).passed, false);
  const undeclared = evidence('power.so', { needed: ['bridge.so'], requests: [request(false)] });
  assert.equal(strictClosure([undeclared], [evidence('bridge.so', { needed: ['required.so'] }),
    evidence('required.so', { definitions: [{ name: 'state', type: 'OBJECT', size: 8, version: 'V1' }] })]).passed, false);
  assert.equal(strictClosure([root], [required, bridge, evidence('other.so', { arch: 'arm', definitions: [{ name: 'state', type: 'OBJECT', size: 8, version: 'V1' }] })]).passed, false);
});

test('missing, conflicting or mutated strict evidence cannot become an empty successful catalog', () => {
  const root = evidence('power.so', { needed: ['required.so'], requests: [request(false)] });
  const provider = evidence('required.so', { definitions: [{ name: 'state', type: 'OBJECT', size: 8, version: 'V1' }] });
  assert.equal(strictClosure([{ ...root, strictEvidence: undefined }], [provider]).passed, false);
  assert.equal(strictClosure([root], [{ ...provider, strictEvidence: undefined }]).passed, false);
  assert.equal(strictClosure([{ ...root, allVersionedImports: root.allVersionedImports.map(row => ({ ...row, versionProvider: 'other.so' })) }], [provider]).passed, false);
  assert.equal(strictClosure([root], [{ ...provider, definitions: [] }]).passed, false);
  assert.equal(strictClosure([], [provider]).passed, false);
});

test('GNU independent evidence rejects altered kind, binding, size, needed provider and missing/truncated tables', () => {
  const source = syntheticPowerElf({ soname: 'power.so', needed: ['required.so'], requests: [request(true)] });
  const binary = parsePowerBinary(source.bytes);
  for (const text of [source.text.replace('8 OBJECT WEAK', '4 OBJECT WEAK'), source.text.replace('8 OBJECT WEAK', '8 FUNC WEAK'),
    source.text.replace('8 OBJECT WEAK', '8 OBJECT GLOBAL'), source.text.replace('File: required.so', 'File: other.so'),
    source.text.replace('Shared library: [required.so]', 'Shared library: [other.so]'),
    source.text.slice(0, source.text.indexOf('Version symbols section')), source.text.replace('contains 2 entries', 'contains 3 entries')]) {
    assert.throws(() => crossCheckPowerGnu(binary, text), /Power strict ELF evidence rejected/);
  }
  const bytes = Buffer.from(source.bytes); bytes[5] = 2;
  assert.throws(() => parsePowerBinary(bytes), /header/);
  assert.throws(() => parsePowerBinary(source.bytes.subarray(0, source.shoff + 10)), /bounds/);
});

test('rejected GNU symbol evidence keeps bounded independent fields without accepting or mutating its binary', () => {
  const source = syntheticPowerElf({soname:'fixture.so',definitions:[{name:'state',type:'OBJECT',size:8}]});
  const binary = parsePowerBinary(source.bytes), before = JSON.stringify(binary);
  const changed = source.text.replace('8 OBJECT GLOBAL', '4 OBJECT GLOBAL');
  assert.notEqual(changed, source.text);
  assert.throws(() => crossCheckPowerGnu(binary, changed), error => {
    const row = error.powerElfMismatch;
    assert.deepEqual(row.differingFields,['size']);assert.equal(row.binary.size,8);assert.equal(row.gnu.size,4);
    assert.equal(row.accepted,false);assert.equal(row.rawMetadataUnchanged,true);assert.equal(row.symbolName.preview,'state');
    assert.ok(Buffer.byteLength(JSON.stringify(row))<2048);return true;
  });
  assert.equal(JSON.stringify(binary), before);
});

test('ARM32 GNU OS-specific type 10 retains the complete IFUNC row and every independent equality check', () => {
  const source = syntheticPowerElf({ arch: 'arm', soname: 'libc.so', definitions: [
    { name: 'strcat', type: 'IFUNC', value: 0xa4515, size: 32, version: 'LIBC' },
  ] });
  const text = source.text.replace('IFUNC GLOBAL', '<OS specific>: 10 GLOBAL');
  assert.notEqual(text, source.text);
  const before = Buffer.from(source.bytes), result = powerElfEvidence(source.bytes, text);
  assert.equal(validPowerEvidence(result), true);
  const row = result.versionedExports[0];
  assert.deepEqual([row.name, row.type, row.binding, row.visibility, row.value, row.size, row.version],
    ['strcat', 'IFUNC', 'GLOBAL', 'DEFAULT', 'a4515', 32, 'LIBC']);
  for (const mutate of [
    value => value.replace('<OS specific>: 10', '<OS specific>: 11'),
    value => value.replace('<OS specific>: 10', '<OS specific>: 010'),
    value => value.replace('<OS specific>: 10', '<OS specific>: 10 extra'),
    value => value.replace('000a4515 32', '000a4514 32'),
    value => value.replace('32 <OS specific>', '31 <OS specific>'),
    value => value.replace('10 GLOBAL DEFAULT', '10 WEAK DEFAULT'),
    value => value.replace('10 GLOBAL DEFAULT', '10 GLOBAL HIDDEN'),
    value => value.replace('DEFAULT 4 strcat', 'DEFAULT 5 strcat'),
    value => value.replace('strcat@@LIBC', 'strcat@@OTHER'),
  ]) {
    const changed = mutate(text);
    assert.notEqual(changed, text);
    assert.throws(() => powerElfEvidence(source.bytes, changed), /Power strict ELF evidence rejected/);
  }
  const wrongKind = syntheticPowerElf({ arch: 'arm', soname: 'libc.so', definitions: [{ name: 'strcat', type: 'FUNC' }] });
  assert.throws(() => powerElfEvidence(wrongKind.bytes, wrongKind.text.replace('FUNC GLOBAL', '<OS specific>: 10 GLOBAL')), /Power strict ELF evidence rejected/);
  const otherAbi = syntheticPowerElf({ soname: 'libc.so', definitions: [{ name: 'strcat', type: 'IFUNC' }] });
  assert.throws(() => powerElfEvidence(otherAbi.bytes, otherAbi.text.replace('IFUNC GLOBAL', '<OS specific>: 10 GLOBAL')), /Power strict ELF evidence rejected/);
  assert.deepEqual(source.bytes, before);
});

test('reserved indices, hidden versions, default exports and base index-one definitions remain distinct', () => {
  const unversioned = evidence('power.so', { needed: ['required.so'], requests: [{ name: 'call', type: 'FUNC' }] });
  const baseProvider = evidence('required.so', { base: true, definitions: [{ name: 'call', type: 'FUNC' }] });
  assert.equal(baseProvider.versionedExports[0].version, null); assert.equal(baseProvider.versionedExports[0].versionIndex, 1);
  assert.equal(strictClosure([unversioned], [baseProvider]).passed, true);
  const hidden = evidence('required.so', { definitions: [{ name: 'call', type: 'FUNC', version: 'V1', hidden: true }] });
  assert.equal(hidden.versionedExports[0].default, false); assert.equal(strictClosure([unversioned], [hidden]).passed, false);
  const named = evidence('power.so', { needed: ['required.so'], requests: [{ name: 'call', type: 'FUNC', version: 'V1', provider: 'required.so' }] });
  assert.equal(strictClosure([named], [hidden]).passed, true);
  const reserved = syntheticPowerElf({ soname: 'required.so', definitions: [{ name: 'call', type: 'FUNC', versionIndex: 0 }] });
  assert.equal(strictClosure([unversioned], [{ path: 'required.so', name: 'required.so', ...powerElfEvidence(reserved.bytes, reserved.text) }]).passed, false);
  const invalid = syntheticPowerElf({ soname: 'required.so', definitions: [{ name: 'call', type: 'FUNC' }], hiddenReserved: true });
  assert.throws(() => powerElfEvidence(invalid.bytes, invalid.text), /hidden reserved/);
});

test('static explanations require one verified unversioned object definition and actual final binary/GNU evidence', () => {
  const object = evidence('android.o', { rel: true, requests: [{ name: 'state', type: 'OBJECT', size: 8 }] });
  const inputSymbols = evidence('crt.o', { rel: true, definitions: [{ name: 'state', type: 'OBJECT', size: 8, visibility: 'HIDDEN' }] });
  const finalSource = syntheticPowerElf({ dualTables: true, definitions: [{ name: 'state', type: 'OBJECT', size: 8, visibility: 'HIDDEN', binding: 'LOCAL' }] });
  const finalSymbols = powerElfEvidence(finalSource.bytes, finalSource.text, { table: '.symtab' });
  const finalElf = powerElfEvidence(finalSource.bytes, finalSource.text);
  const audit = strictClosure([object], []);
  const input = { member: 'crt.o', verified: true, abi: object.abi, sha256: inputSymbols.binarySha256, symbols: inputSymbols };
  const options = { abi: object.abi, linkPassed: true, inputs: [input], finalSymbols, finalElf, finalImports: [] };
  assert.equal(explainPowerStaticGaps(audit, options).passed, true);
  for (const override of [{ inputs: [input, input] }, { linkPassed: false }, { inputs: [{ ...input, verified: false }] },
    { finalSymbols: { ...finalSymbols, definitions: [] } }, { finalElf: { ...finalElf, binarySha256: 'changed' } },
    { finalElf: inputSymbols }, { finalImports: [{ name: 'state' }] }]) assert.equal(explainPowerStaticGaps(audit, { ...options, ...override }).passed, false);
  for (const override of [{ requester: 'required.so' }, { version: 'V1', versionProvider: 'required.so', versionIndex: 2 }, { type: 'FUNC' }, { size: 4 }]) {
    assert.equal(explainPowerStaticGaps({ ...audit, symbolGaps: audit.symbolGaps.map(gap => ({ ...gap, ...override })) }, options).passed, false);
  }
  assert.equal(powerDefinitionMatch(object.allVersionedImports[0], { ...inputSymbols.definitions[0], type: 'FUNC' }, { staticDefinition: true }), false);
});
