import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {tmpdir} from 'node:os';
import {EventEmitter} from 'node:events';
import {PassThrough} from 'node:stream';
import {brotliCompressSync} from 'node:zlib';
import {parseReadelf} from '../scripts/native-audit.mjs';
import {parseListing} from '../scripts/audio-hal-audit.mjs';
import {
  BASELINE,SOURCE_PINS,DONOR,BASE_VENDOR,VENDOR_REPORT,CLOSED_GATES,OPTIONAL_PROPERTY_PATHS,sha256,
  assertHosted,verifyPinnedSource,verifyCollectorSelf,verifyVendorReport,implementation,
  vendorContractObservations,includeHint,dynamicSymbols,parseElfEvidence,
  compareFrameworkContracts,collectFrameworkSurface,collectVendorContractTargets,
  decodeDebugfs,validatePlan,reconstructFromChild,evidenceWriter,commitReport,collectRole,captureInput,rehashInputs,
} from '../scripts/audio-contract-audit.mjs';

const root=new URL('..',import.meta.url).pathname;
const temporary=()=>fs.mkdtempSync(path.join(process.platform==='android'?'/data/data/com.termux/files/usr/tmp/opencode':tmpdir(),'audio-contract-test-'));
const digest='a'.repeat(64),dependency='android.hardware.audio@5.0.so';
function elf(abi='ARM32'){
  const bytes=Buffer.alloc(64);bytes.set([0x7f,0x45,0x4c,0x46,abi==='ARM64'?2:1,1]);
  bytes.writeUInt16LE(abi==='ARM64'?183:40,18);return bytes;
}
function readelf(abi='ARM32',needed=[dependency,'libc.so']){
  return Buffer.from([
    `Class: ELF${abi==='ARM64'?64:32}`,"Data: 2's complement, little endian",`Machine: ${abi==='ARM64'?'AArch64':'ARM'}`,
    ...needed.map(name=>` (NEEDED) Shared library: [${name}]`),
    "Symbol table '.dynsym' contains 6 entries:",
    ' Num: Value Size Type Bind Vis Ndx Name',
    ' 0: 00000000 0 NOTYPE LOCAL DEFAULT UND',
    ' 1: 00000000 0 FUNC GLOBAL DEFAULT UND open@LIBC (2)',
    ' 2: 00000000 0 NOTYPE WEAK DEFAULT UND optional@LIBC_R (3)',
    ' 3: 00000010 4 FUNC GLOBAL DEFAULT 12 HIDL_FETCH_IDevicesFactory',
    ' 4: 00000020 4 <OS specific>: 10 WEAK PROTECTED 12 factory@@AUDIO_1',
    ' 5: 00000030 4 OBJECT GLOBAL HIDDEN 12 private_state',
    '',"Version needs section '.gnu.version_r' contains 2 entries:",' Name: LIBC',' Name: LIBC_R',
  ].join('\n'));
}
function impl(abi='ARM32',version='5.0',family='android.hardware.audio'){
  return {path:`/vendor/${abi==='ARM64'?'lib64':'lib'}/hw/${family}@${version}-impl.so`,abi,sha256:sha256(elf(abi)),
    needed:[`${family}@${version}.so`,'libc.so']};
}
function reportFixture(){
  const service={path:'/vendor/bin/hw/android.hardware.audio.service',abi:'ARM32',sha256:sha256(elf()),needed:[dependency,'libc.so']};
  return {roles:[{role:'base',elf:[service,impl(),impl('ARM64')],files:[
    {path:'/vendor/etc/audio_policy_configuration.xml',sha256:digest,capped:true,includesCapped:false,
      includes:['default_volume_tables.xml']},
    {path:'/vendor/etc/audio/audio_policy_configuration.xml',sha256:'b'.repeat(64),capped:true,includesCapped:false,
      includes:['/vendor/etc/default_volume_tables.xml']},
  ]}]};
}
function adapters(members){
  const retained=new Map(),requests=[];
  const retain=(name,input)=>{assert.equal(retained.has(name),false,'evidence name reused');const bytes=Buffer.from(input);
    retained.set(name,bytes);return {file:name,bytes:bytes.length,sha256:sha256(bytes)};};
  const read=(operation,target,limit)=>{
    requests.push({operation,target});const item=members.get(target);
    let bytes;
    if(operation==='stat'){
      if(item)bytes=Buffer.from(`Inode: ${item.inode} Type: ${item.type??'regular'} Size: ${item.bytes.length}`);
      else if(target==='/'||[...members.keys()].some(name=>name.startsWith(target+'/')))bytes=Buffer.from('Inode: 2 Type: directory Size: 4096');
      else return null;
    }else if(operation==='ls'){
      bytes=Buffer.from('/2/040755/0/0/./4096/\n'+[...members].filter(([name])=>path.posix.dirname(name)===target)
        .map(([name,row])=>`/${row.inode}/${row.type==='symlink'?'120777':'100644'}/0/0/${path.posix.basename(name)}/${row.bytes.length}/`).join('\n')+'\n');
    }else{assert.equal(operation,'cat');assert.ok(item);bytes=item.bytes;}
    assert.ok(bytes.length<=limit);return bytes;
  };
  return {read,retain,retained,requests};
}

test('accepted helper closure, fixed identities and workflow collector pin agree',async()=>{
  assert.equal(BASELINE,'9RMWkr');assert.equal(SOURCE_PINS.length,6);
  assert.equal(DONOR.version,'V12.0.6.0.QFKMIXM');assert.equal(BASE_VENDOR.version,'V12.0.6.0.RJUMIXM');
  assert.equal(VENDOR_REPORT.run,'48338253327');assert.ok(Object.values(CLOSED_GATES).every(value=>value===false));
  assert.equal((await verifyPinnedSource()).length,6);
  const bytes=fs.readFileSync(path.join(root,'scripts/audio-contract-audit.mjs'));
  const workflow=fs.readFileSync(path.join(root,'.github/workflows/audio-contract-audit.yml'),'utf8');
  assert.match(workflow,new RegExp(`AUDIO_CONTRACT_AUDIT_SCRIPT_SHA256: ${sha256(bytes)}\\b`));
  assert.equal((await verifyCollectorSelf(path.join(root,'scripts/audio-contract-audit.mjs'),sha256(bytes))).sha256,sha256(bytes));
});

test('operational boundary rejects phone, self-hosted and foreign repository contexts',()=>{
  const env={GITHUB_ACTIONS:'true',RUNNER_OS:'Linux',RUNNER_ENVIRONMENT:'github-hosted',GITHUB_REPOSITORY:'lyanteo/vayu-miui-a10',
    GITHUB_RUN_ID:'1',GITHUB_SHA:'a'.repeat(40)};
  assertHosted(env,'linux','x64');assert.throws(()=>assertHosted(env,'android','arm64'),/GitHub-hosted/);
  for(const changes of [{RUNNER_ENVIRONMENT:'self-hosted'},{GITHUB_REPOSITORY:'elsewhere/repo'},{GITHUB_RUN_ID:'0'}])
    assert.throws(()=>assertHosted({...env,...changes},'linux','x64'));
});

test('manifest-only versions and filename-only implementations do not satisfy the compiled interface candidate',()=>{
  const fixture=reportFixture();fixture.roles[0].manifest={version:'5.0',implemented:true};
  fixture.roles[0].elf[1].needed=['libc.so'];
  const observed=vendorContractObservations(fixture);
  assert.equal(observed.manifestUsedAsImplementation,false);
  assert.equal(observed.implementations[0].ownInterfaceDependencyObserved,false);
  assert.equal(observed.interfaceRegistrationProven,false);
  assert.throws(()=>implementation({...impl(),abi:'ARM64'}),/directory\/ABI/);
  const compared=compareFrameworkContracts({elf:[{path:'/system/lib/libaudiohal@5.0.so',abi:'ARM32',sha256:digest,needed:[dependency]}]},
    {elf:fixture.roles[0].elf});
  assert.equal(compared.rows[0].serviceCandidates[0].implementations.length,0);
});

test('remote ARM32 service candidates are kept separate from an ARM64 framework client',()=>{
  const compared=compareFrameworkContracts({elf:[{path:'/system/lib64/libaudiohal@5.0.so',abi:'ARM64',sha256:digest,needed:[dependency]}]},
    {elf:reportFixture().roles[0].elf});
  const row=compared.rows[0];assert.equal(row.client.abi,'ARM64');assert.equal(row.serviceCandidates[0].abi,'ARM32');
  assert.equal(row.serviceCandidates[0].implementations.length,1);
  assert.equal(row.serviceCandidates[0].implementations[0].abi,'ARM32');
  assert.equal(row.binderCrossAbiValidated,false);assert.equal(row.compatibilityValidated,false);
  assert.equal(compared.effectiveFactorySelected,false);assert.equal(compared.providerClosureValidated,false);
  assert.equal(compareFrameworkContracts({elf:[{needed:['libc.so']}]},{elf:[]}).frameworkInterfaceDependencyObserved,false);
});

test('policy root hashes and uncollected include targets remain explicit obligations',()=>{
  const observed=vendorContractObservations(reportFixture());assert.notEqual(observed.policyRoots[0].sha256,observed.policyRoots[1].sha256);
  assert.ok(observed.policyRoots.every(row=>row.diagnosticLinesCapped&&row.includeHints[0].targetObservedInReport===false));
  assert.equal(observed.policyRootSelected,false);assert.equal(observed.includeGraphValidated,false);
  assert.equal(includeHint('/vendor/etc/audio/root.xml','/vendor/etc/volume.xml').target,'/vendor/etc/volume.xml');
  for(const href of ['../../data/a','https://host/a','/data/a','/vendor/etc/../x','a//b','a\\b','x\nq'])
    assert.equal(includeHint('/vendor/etc/root.xml',href).target,null);
});

test('full dynamic symbols preserve weak imports, symbol versions, visibility and IFUNC spelling',()=>{
  const rows=dynamicSymbols(readelf().toString());assert.equal(rows.length,6);
  assert.deepEqual(rows[2],{index:2,value:'00000000',size:0,type:'NOTYPE',binding:'WEAK',visibility:'DEFAULT',section:'UND',
    rawName:'optional@LIBC_R',name:'optional',version:'LIBC_R',defaultVersion:false,undefined:true});
  assert.equal(rows[4].type,'<OS specific>: 10');assert.equal(rows[4].defaultVersion,true);
  assert.equal(rows[5].visibility,'HIDDEN');
  const row=parseElfEvidence(elf(),readelf(),parseReadelf);assert.equal(row.symbolParser,2);
  assert.equal(row.strongImportCount,1);assert.equal(row.weakImportCount,1);assert.equal(row.dynamicSymbols.length,6);
  assert.equal(row.providerClosureValidated,false);
});

test('truncated symbol tables, parser disagreement and wrong machine cannot become evidence',()=>{
  assert.throws(()=>dynamicSymbols(readelf().toString().replace('contains 6 entries','contains 7 entries')),/Truncated/);
  assert.throws(()=>dynamicSymbols(readelf().toString().replace('2: 00000000','7: 00000000')),/index differs/);
  assert.throws(()=>parseElfEvidence(elf(),readelf(),()=>({...parseReadelf(readelf().toString()),imports:[]})),/Parser-2/);
  assert.throws(()=>parseElfEvidence(elf('ARM64'),readelf(),parseReadelf),/Class/);
  assert.throws(()=>dynamicSymbols("Symbol table '.dynsym' contains 1 entries:\n0: malformed"),/Unrecognized/);
});

test('framework collector exercises listings, actual-byte ABI checks and complete symbol retention with inert adapters',()=>{
  let inode=10;const members=new Map([
    ['/system/bin/audioserver',elf()],['/system/lib/libaudiohal@5.0.so',elf()],
    ['/system/lib64/libaudiohal@5.0.so',elf('ARM64')],
    ['/system/etc/init/audioserver.rc',Buffer.from('service audioserver /system/bin/audioserver\n')],
    ['/system/etc/ld.config.29.txt',Buffer.from('namespace.default.search.paths = /system/${LIB}\n')],
    ['/system/build.prop',Buffer.from('ro.build.version.release=10\n')],
  ].map(([name,bytes])=>[name,{bytes,inode:inode++}]));
  const adapter=adapters(members);
  const observed=collectFrameworkSurface({...adapter,parseListing,parseReadelf,inspect:(raw,bytes)=>readelf(bytes[4]===2?'ARM64':'ARM32')});
  assert.ok(Object.values(observed.coverage).every(Boolean));assert.equal(observed.elf.length,3);
  for(const row of observed.elf){assert.equal(row.weakImportCount,1);assert.equal(row.dynamicSymbols,undefined);
    const table=JSON.parse(adapter.retained.get(row.symbols.file));assert.equal(table.abi,row.abi);
    assert.equal(table.elfSha256,row.sha256);assert.equal(table.symbols[2].binding,'WEAK');}
  assert.equal(observed.namespaceValidated,false);assert.equal(observed.providerClosureValidated,false);
  assert.ok(adapter.requests.every(row=>['stat','ls','cat'].includes(row.operation)));
});

function frameworkFixture(change=()=>{}){
  let inode=80;const members=new Map([
    ['/system/bin/audioserver',elf()],['/system/lib/libaudiohal@5.0.so',elf()],
    ['/system/lib64/libaudiohal@5.0.so',elf('ARM64')],
    ['/system/etc/init/audioserver.rc',Buffer.from('service audioserver /system/bin/audioserver\n')],
    ['/system/etc/ld.config.29.txt',Buffer.from('namespace.default.search.paths = /system/${LIB}\n')],
    ['/system/build.prop',Buffer.from('ro.build.version.release=10\n')],
  ].map(([name,bytes])=>[name,{bytes,inode:inode++}]));
  change(members);const adapter=adapters(members);
  const options={...adapter,parseListing,parseReadelf,inspect:(raw,bytes)=>readelf(bytes[4]===2?'ARM64':'ARM32')};
  return {...adapter,options,run:()=>collectFrameworkSurface(options)};
}
function assertNoLinkedReads(requests,linked){
  const forbidden=requests.filter(row=>linked.some(target=>row.target.startsWith(target+'/')
    ||row.target===target&&row.operation!=='stat'));
  assert.deepEqual(forbidden,[],'No linked target content, listing or descendant lookup is allowed');
}

test('every selected optional property symlink is stat-only unresolved evidence while other collection continues',()=>{
  const expected=['/system/default.prop','/default.prop','/prop.default','/system/product/build.prop',
    '/system/product/etc/prop.default','/system/etc/prop.default'];
  assert.deepEqual(OPTIONAL_PROPERTY_PATHS,expected);
  const fixture=frameworkFixture(members=>{for(const [index,target] of expected.entries())members.set(target,
    {inode:100+index,type:'symlink',bytes:Buffer.from('fixture-only-unknown-target')});});
  const roles=[],observed=collectRole(roles,collectFrameworkSurface,fixture.options);
  assert.equal(roles[0],observed);assert.equal(observed.collectionComplete,true);assert.equal(observed.surfaceComplete,true);
  assert.equal(observed.unresolved.length,expected.length);assert.equal(observed.elf.length,3);
  assertNoLinkedReads(fixture.requests,expected);
  for(const target of expected){
    const row=observed.unresolved.find(item=>item.path===target);assert.ok(row);
    assert.equal(row.kind,'symlink');assert.equal(row.scope,'selected-file');assert.equal(row.observedAt,target);
    assert.equal(row.required,false);assert.equal(row.linkTarget,null);assert.equal(row.linkTargetResolved,false);
    assert.equal(row.contentRead,false);assert.equal(row.selectionProven,false);
    assert.ok(row.stat.bytes<=64*1024);assert.equal(sha256(fixture.retained.get(row.stat.file)),row.stat.sha256);
    assert.equal(observed.text.some(item=>item.path===target),false);assert.equal(observed.missing.some(item=>item.path===target),false);
  }
  assert.equal(observed.optionalPropertiesResolved,false);assert.equal(observed.selectionProven,false);
  assert.equal(observed.namespaceValidated,false);assert.equal(observed.providerClosureValidated,false);
  for(const target of expected){const at=fixture.requests.findIndex(row=>row.operation==='stat'&&row.target===target);
    assert.deepEqual(fixture.requests.slice(at-1,at+1).map(row=>row.target),[path.posix.dirname(target),target]);}
  assert.ok(fixture.requests.some(row=>row.operation==='cat'&&row.target==='/system/etc/ld.config.29.txt'));
});

test('optional property symlink stat without Size fails closed before content reads',()=>{
  const fixture=frameworkFixture(members=>members.set('/default.prop',
    {inode:190,type:'symlink',bytes:Buffer.alloc(0)}));
  const baseRead=fixture.options.read;
  fixture.options.read=(operation,target,limit)=>{
    if(operation==='stat'&&target==='/default.prop'){
      fixture.requests.push({operation,target});return Buffer.from('Inode: 190 Type: symlink');
    }
    return baseRead(operation,target,limit);
  };
  const roles=[];
  assert.throws(()=>collectRole(roles,collectFrameworkSurface,fixture.options),/Unrecognized image stat/);
  assert.equal(roles.length,1);assert.equal(roles[0].collectionComplete,false);assert.equal(roles[0].surfaceComplete,false);
  assertNoLinkedReads(fixture.requests,['/default.prop']);
  assert.equal(fixture.requests.some(row=>row.operation==='cat'&&row.target==='/default.prop'),false);
});

// Verbatim donor /system/bin/perfservice sourceInode, binaries[1], from saved
// policy-service-audit run 48029499436 (report SHA-256
// 6d6788e37bf5165245ee6b707f96e8492b0cdae9054651b0fa888ca7a9c6a938).
const savedFileStat=Buffer.from(`Inode: 871   Type: regular    Mode:  0755   Flags: 0x80000
Generation: 0    Version: 0x00000000:00000000
User:     0   Group:  2000   Project:     0   Size: 35512
File ACL: 0
Links: 1   Blockcount: 72
Fragment:  Address: 0    Number: 0    Size: 0
 ctime: 0x495c0780:00000000 -- Thu Jan  1 00:00:00 2009
 atime: 0x495c0780:00000000 -- Thu Jan  1 00:00:00 2009
 mtime: 0x495c0780:00000000 -- Thu Jan  1 00:00:00 2009
crtime: 0x495c0780:00000000 -- Thu Jan  1 00:00:00 2009
Size of extra inode fields: 32
Extended attributes:
  security.selinux (31) = "u:object_r:perfservice_exec:s0\\000"
EXTENTS:
(0-8):139465-139473
`);

test('saved complete debugfs stat uses file Size independently of Fragment Size',()=>{
  assert.equal(savedFileStat.length,615);
  assert.equal(sha256(savedFileStat),'5c400b7fbe376b86fb2e0810f829f226caafdc29e1d236a25e2dc0b4e9f9e568');
  const target='/system/build.prop',content=Buffer.alloc(35512,0x20);
  const fixture=frameworkFixture(members=>members.set(target,{inode:871,bytes:content})),baseRead=fixture.options.read;
  fixture.options.read=(operation,name,limit)=>{
    if(operation==='stat'&&name===target){fixture.requests.push({operation,target:name});return savedFileStat;}
    return baseRead(operation,name,limit);
  };
  const roles=[],observed=collectRole(roles,collectFrameworkSurface,fixture.options);
  assert.equal(observed.collectionComplete,true);assert.equal(observed.surfaceComplete,true);
  const row=observed.text.find(item=>item.path===target);assert.equal(row.bytes,35512);assert.equal(row.sha256,sha256(content));
  assert.deepEqual(fixture.retained.get(`${sha256(target)}-stat.txt`),savedFileStat);
  assert.ok(fixture.requests.some(item=>item.operation==='cat'&&item.target===target));
  assert.equal(observed.namespaceValidated,false);assert.equal(observed.providerClosureValidated,false);
});

test('complete optional symlink stat retains file Size with Fragment Size and never follows the link',()=>{
  for(const bytes of [0,8])for(const ending of ['\n','\r\n']){
    const raw=Buffer.from(savedFileStat.toString().replace('Type: regular','Type: symlink')
      .replace('Size: 35512',`Size: ${bytes}\t `).replaceAll('\n',ending));
    const fixture=frameworkFixture(members=>members.set('/default.prop',{inode:871,type:'symlink',bytes:Buffer.alloc(bytes)}));
    const baseRead=fixture.options.read;
    fixture.options.read=(operation,target,limit)=>{
      if(operation==='stat'&&target==='/default.prop'){fixture.requests.push({operation,target});return raw;}
      return baseRead(operation,target,limit);
    };
    const observed=fixture.run(),row=observed.unresolved.find(item=>item.path==='/default.prop');
    assert.equal(observed.collectionComplete,true);assert.equal(observed.surfaceComplete,true);
    assert.equal(row.inode,871);assert.equal(row.bytes,bytes);assert.equal(row.required,false);
    assert.equal(row.linkTarget,null);assert.equal(row.linkTargetResolved,false);
    assert.equal(row.contentRead,false);assert.equal(row.selectionProven,false);
    assert.deepEqual(fixture.retained.get(row.stat.file),raw);assert.equal(row.stat.sha256,sha256(raw));
    assert.equal(observed.optionalPropertiesResolved,false);assertNoLinkedReads(fixture.requests,['/default.prop']);
  }
});

test('malformed file Size fails closed before optional symlink content or descendants are read',()=>{
  const fields=['Size: 8 junk','Size:\n8','Size:\r\n8','Size: 8x','Size: -8','Size: 8.0',
    'Size: 8e0','Size: 0x8','Size: 9007199254740992','Size: 8 Size: 8','Size: 8\nSize: 8',
    'Size: 8\nSize:\n8','Size:',''];
  const fragment='Fragment:  Address: 0    Number: 0    Size: 0';
  for(const field of fields)for(const full of [false,true]){
    const raw=Buffer.from(full?`Inode: 190 Type: symlink\nUser: 0 Group: 0 Project: 0 ${field}\n${fragment}\n`
      :`Inode: 190 Type: symlink ${field}`);
    const fixture=frameworkFixture(members=>members.set('/default.prop',{inode:190,type:'symlink',bytes:Buffer.alloc(8)}));
    const baseRead=fixture.options.read;
    fixture.options.read=(operation,target,limit)=>{
      if(operation==='stat'&&target==='/default.prop'){fixture.requests.push({operation,target});return raw;}
      return baseRead(operation,target,limit);
    };
    const roles=[];
    assert.throws(()=>collectRole(roles,collectFrameworkSurface,fixture.options),/Unrecognized image stat|Unsafe image stat integer/,
      `Must reject ${JSON.stringify(raw.toString())}`);
    assert.equal(roles.length,1);assert.equal(roles[0].collectionComplete,false);assert.equal(roles[0].surfaceComplete,false);
    assert.equal(roles[0].unresolved.some(row=>row.path==='/default.prop'),false);
    assertNoLinkedReads(fixture.requests,['/default.prop']);
  }
});

test('optional properties under linked ancestors stop before descendant stat and share exact bounded provenance',()=>{
  for(const ancestor of ['/system/product','/system/product/etc']){
    const fixture=frameworkFixture(members=>members.set(ancestor,{inode:140,type:'symlink',bytes:Buffer.alloc(0)}));
    const observed=fixture.run();assert.equal(observed.collectionComplete,true);assertNoLinkedReads(fixture.requests,[ancestor]);
    const affected=OPTIONAL_PROPERTY_PATHS.filter(target=>target.startsWith(ancestor+'/'));
    const observations=observed.unresolved.filter(row=>row.observedAt===ancestor);
    assert.deepEqual(observations.map(row=>row.path),affected);
    assert.ok(observations.every(row=>row.scope==='ancestor'&&row.linkTarget===null&&row.required===false));
    assert.equal(new Set(observations.map(row=>row.stat.file)).size,1);
    assert.equal(observed.optionalPropertiesResolved,false);
  }
});

test('optional ordinary properties are still collected and optional directories or malformed stats fail closed',()=>{
  const ordinary=frameworkFixture(members=>{for(const [index,target] of OPTIONAL_PROPERTY_PATHS.entries())members.set(target,
    {inode:150+index,bytes:Buffer.from('ro.build.fixture=unselected\n')});}).run();
  assert.equal(ordinary.unresolved.length,0);
  assert.ok(OPTIONAL_PROPERTY_PATHS.every(target=>ordinary.text.some(row=>row.path===target)));
  const directory=frameworkFixture(members=>members.set('/default.prop',{inode:170,type:'directory',bytes:Buffer.alloc(0)}));
  assert.throws(directory.run,/nonregular/);assert.equal(directory.requests.some(row=>row.operation==='cat'&&row.target==='/default.prop'),false);
  const malformed=frameworkFixture(),baseRead=malformed.options.read;
  malformed.options.read=(operation,target,limit)=>operation==='stat'&&target==='/default.prop'
    ?Buffer.from('Inode: NaN Type: symlink Size: 8'):baseRead(operation,target,limit);
  assert.throws(malformed.run,/Unrecognized image stat/);
  const oversized=frameworkFixture(),ordinaryRead=oversized.options.read;
  oversized.options.read=(operation,target,limit)=>operation==='stat'&&target==='/default.prop'
    ?Buffer.alloc(64*1024+1):ordinaryRead(operation,target,limit);
  assert.throws(oversized.run,/read bound/);
  assert.equal(oversized.requests.some(row=>row.operation==='cat'&&row.target==='/default.prop'),false);
  const missing=frameworkFixture().run();
  for(const target of OPTIONAL_PROPERTY_PATHS.filter(target=>target!=='/system/etc/prop.default'))
    assert.ok(missing.missing.some(row=>row.path===target&&row.required===false));
});

test('required framework targets and directories stay strict without following final or ancestor symlinks',()=>{
  for(const target of ['/system/bin/audioserver','/system/lib/libaudiohal@5.0.so','/system/lib64/libaudiohal@5.0.so','/system/build.prop',
    '/system/etc/init/audioserver.rc','/system/etc/ld.config.29.txt','/system/etc/audio_policy_configuration.xml','/system','/system/bin','/system/etc']){
    const fixture=frameworkFixture(members=>{const before=members.get(target);members.set(target,
      {inode:before?.inode??180,type:'symlink',bytes:Buffer.alloc(0)});});
    const roles=[];assert.throws(()=>collectRole(roles,collectFrameworkSurface,fixture.options),/symlink\/nonregular/);
    assertNoLinkedReads(fixture.requests,[target]);assert.equal(roles.length,1);
    assert.equal(roles[0].collectionComplete,false);assert.equal(roles[0].surfaceComplete,false);
    const failure=roles[0].unresolved.find(row=>row.observedAt===target);assert.equal(failure.required,true);
    assert.equal(failure.linkTarget,null);assert.equal(failure.contentRead,false);
  }
});

test('collection failure retains completed role objects through input rehash and authenticated completion',async()=>{
  const fixture=frameworkFixture(members=>{
    members.set('/default.prop',{inode:190,type:'symlink',bytes:Buffer.alloc(0)});
    members.get('/system/etc/ld.config.29.txt').type='symlink';
  });
  const report={status:'collecting',roles:[],inputIntegrity:[],errors:[],omissions:[],gates:{...CLOSED_GATES}};
  try{collectRole(report.roles,collectFrameworkSurface,fixture.options);assert.fail('Required linked linker text must fail');}
  catch(error){report.errors.push(error.message);report.status='blocked-audio-contract-collection';}
  assert.equal(report.roles[0].elf.length,3);assert.equal(report.roles[0].text.length,2);
  assert.equal(report.roles[0].collectionComplete,false);assert.equal(report.roles[0].unresolved.length,2);
  assertNoLinkedReads(fixture.requests,['/default.prop','/system/etc/ld.config.29.txt']);
  const directory=temporary();try{
    const inputs=['stable','changed','removed'].map(name=>path.join(directory,name)),ledger=[];
    for(const file of inputs){fs.writeFileSync(file,'original fixture');await captureInput(file,null,1024,ledger);}
    fs.writeFileSync(inputs[1],'changed fixture');fs.unlinkSync(inputs[2]);
    await rehashInputs(ledger,report);
    assert.deepEqual(report.inputIntegrity.map(row=>row.unchanged),[true,false,false]);
    assert.ok(report.errors.some(row=>row.startsWith('Input drift:')));assert.ok(report.errors.some(row=>row.startsWith('Input recheck failed:')));
    const stage=path.join(directory,'stage'),out=path.join(directory,'out');fs.mkdirSync(stage);
    commitReport(stage,out,report);
    const completion=JSON.parse(fs.readFileSync(path.join(out,'completion.json')));
    for(const row of completion.outputs){const bytes=fs.readFileSync(path.join(out,row.file));assert.equal(bytes.length,row.bytes);assert.equal(sha256(bytes),row.sha256);}
    const saved=JSON.parse(fs.readFileSync(path.join(out,'audio-contract-audit.json')));
    assert.equal(saved.status,'blocked-audio-contract-collection');assert.equal(saved.roles[0].elf.length,3);
    assert.equal(saved.roles[0].unresolved[0].linkTarget,null);assert.ok(Object.values(saved.gates).every(value=>value===false));
    assert.equal(completion.compatibilityValidated,false);
  }finally{fs.rmSync(directory,{recursive:true,force:true});}
});

function vendorFixture(change=()=>{}){
  const report=reportFixture(),contract=vendorContractObservations(report),members=new Map();let inode=20;
  for(const row of report.roles[0].elf)members.set(row.path.slice('/vendor'.length),{inode:inode++,bytes:elf(row.abi)});
  members.set('/etc/audio_policy_configuration.xml',{inode:inode++,bytes:Buffer.from('<audioPolicyConfiguration><xi:include href="default_volume_tables.xml"/></audioPolicyConfiguration>')});
  members.set('/etc/audio/audio_policy_configuration.xml',{inode:inode++,bytes:Buffer.from('<audioPolicyConfiguration><xi:include href="/vendor/etc/default_volume_tables.xml"/></audioPolicyConfiguration>')});
  members.set('/etc/default_volume_tables.xml',{inode:inode++,bytes:Buffer.from('<volumes/>')});
  for(const row of contract.policyRoots)row.sha256=sha256(members.get(row.path.slice('/vendor'.length)).bytes);
  change(members,contract);const adapter=adapters(members);
  const options={...adapter,contract,parseReadelf,inspect:()=>readelf()};
  return {...adapter,options,run:()=>collectVendorContractTargets(options)};
}
test('vendor collector binds accepted ELF hashes/dependencies and follows include bytes outside the old filename filter',()=>{
  const fixture=vendorFixture(),observed=fixture.run();assert.equal(observed.elf.length,2);
  assert.equal(observed.text.length,3);assert.equal(observed.missing.length,0);
  assert.equal(fixture.requests.filter(row=>row.operation==='cat'&&row.target==='/etc/default_volume_tables.xml').length,1);
  assert.equal(fixture.requests.some(row=>row.target.startsWith('/lib64/')),false);
  assert.equal(observed.includeHints.length,2);assert.equal(observed.xmlParsed,false);
  assert.equal(observed.includeGraphValidated,false);assert.equal(observed.policyRootSelected,false);
  assert.ok(observed.elf.every(row=>row.weakImportCount===1&&row.symbols.sha256.length===64));
});

test('missing include bytes, selected symlinks, hash drift and entity declarations stay blocked',()=>{
  assert.equal(vendorFixture(members=>members.delete('/etc/default_volume_tables.xml')).run().missing.length,1);
  assert.throws(()=>vendorFixture(members=>{members.get('/lib/hw/android.hardware.audio@5.0-impl.so').type='symlink';}).run(),/regular/);
  assert.throws(()=>vendorFixture((members,contract)=>{contract.services[0].sha256='0'.repeat(64);}).run(),/accepted run/);
  assert.throws(()=>vendorFixture(members=>{members.get('/etc/default_volume_tables.xml').bytes=Buffer.from('<!DOCTYPE x><volumes/>');}).run(),/entity/);
});

test('vendor required targets keep prior completed objects and never look beneath linked directories',()=>{
  for(const target of ['/bin/hw/android.hardware.audio.service','/lib/hw/android.hardware.audio@5.0-impl.so',
    '/etc/audio_policy_configuration.xml','/etc/audio','/lib','/etc']){
    const fixture=vendorFixture(members=>{const before=members.get(target);members.set(target,
      {inode:before?.inode??210,type:'symlink',bytes:Buffer.alloc(0)});});
    const roles=[];assert.throws(()=>collectRole(roles,collectVendorContractTargets,fixture.options),/symlink\/nonregular/);
    assertNoLinkedReads(fixture.requests,[target]);assert.equal(roles.length,1);assert.equal(roles[0].collectionComplete,false);
    assert.equal(roles[0].surfaceComplete,false);assert.ok(roles[0].readOperations>0);
    assert.ok(roles[0].unresolved.some(row=>row.required&&row.observedAt===target&&row.linkTarget===null));
    if(target==='/lib/hw/android.hardware.audio@5.0-impl.so')assert.equal(roles[0].elf.length,1);
    if(target==='/etc/audio')assert.equal(roles[0].text.length,1);
  }
});

test('debugfs diagnostic and output failures cannot masquerade as file data',()=>{
  assert.equal(decodeDebugfs({stdout:Buffer.alloc(0),stderr:Buffer.from('debugfs: File not found by ext2_lookup\n')},'stat','/system/absent',1024),null);
  assert.throws(()=>decodeDebugfs({stdout:Buffer.alloc(0),stderr:Buffer.from('debugfs: Permission denied\n')},'stat','/system/absent',1024),/diagnostic/);
  assert.throws(()=>decodeDebugfs({status:1,stdout:Buffer.from('fake'),stderr:Buffer.alloc(0)},'cat','/system/file',1024),/failed/);
});

test('OTA plan bounds and compressed stream errors are exercised in memory without child execution',async()=>{
  const plan={imageBytes:4096,dataBytes:4096,operations:[{kind:'new',start:0,end:4096}]};validatePlan(plan);
  assert.throws(()=>validatePlan({...plan,operations:[{kind:'new',start:0,end:8192}]}),/range/);
  assert.throws(()=>validatePlan({...plan,operations:[{kind:'new',start:1,end:4096}]}),/range/);
  const child=()=>{const event=new EventEmitter();event.stdout=new PassThrough();event.stderr=new PassThrough();
    event.kill=()=>{event.stdout.destroy();event.emit('close',null,'SIGKILL');};return event;};
  const good=child();queueMicrotask(()=>{good.stdout.end(brotliCompressSync(Buffer.alloc(4096)));good.stderr.end();good.emit('close',0);});
  const result=await reconstructFromChild(good,plan,'unused',async(p,stream)=>{let bytes=0;for await(const chunk of stream)bytes+=chunk.length;
    assert.equal(bytes,4096);},{timeoutMs:1000,reapMs:100});assert.equal(result.plainBytes,4096);
  const bad=child();queueMicrotask(()=>{bad.stdout.end(Buffer.from('corrupt'));bad.stderr.end();bad.emit('close',0);});
  await assert.rejects(reconstructFromChild(bad,plan,'unused',async(p,stream)=>{for await(const chunk of stream){}},{timeoutMs:1000,reapMs:100}));
});

test('report transaction authenticates both outputs and withholds publication on readback failure',()=>{
  const directory=temporary();try{
    const evidence=path.join(directory,'evidence');fs.mkdirSync(evidence);const retain=evidenceWriter(evidence);
    assert.equal(retain('data.txt','exact').sha256,sha256(Buffer.from('exact')));
    assert.throws(()=>retain('../escape','bad'));
    const report={status:'audio-contract-candidates-collected-runtime-unproved',roles:[],errors:[],omissions:[],gates:{...CLOSED_GATES}};
    const stage=path.join(directory,'stage');fs.mkdirSync(stage);const destination=path.join(directory,'final');
    assert.equal(commitReport(stage,destination,report).length,3);
    const complete=JSON.parse(fs.readFileSync(path.join(destination,'completion.json')));
    assert.equal(complete.compatibilityValidated,false);assert.equal(complete.outputs.length,2);
    const broken=path.join(directory,'broken');fs.mkdirSync(broken);
    assert.throws(()=>commitReport(broken,path.join(directory,'unpublished'),report,{io:{...fs,readFileSync:()=>Buffer.from('drift')}}),/readback differs/);
    assert.equal(fs.existsSync(path.join(directory,'unpublished')),false);
  }finally{fs.rmSync(directory,{recursive:true,force:true});}
});

test('exact accepted report authentication records actual compiled candidates and config omissions',
  {skip:!process.env.AUDIO_VENDOR_REPORT},async()=>{
    const actual=await verifyVendorReport(process.env.AUDIO_VENDOR_REPORT);assert.equal(actual.sha256,VENDOR_REPORT.sha256);
    assert.equal(actual.contract.implementations.length,16);assert.ok(actual.contract.implementations.every(row=>row.ownInterfaceDependencyObserved));
    assert.deepEqual([...new Set(actual.contract.implementations.map(row=>row.version))].sort(),['2.0','4.0','5.0','6.0']);
    assert.deepEqual(actual.contract.services.map(row=>row.abi),['ARM32']);
    assert.ok(actual.contract.policyRoots.every(row=>row.includeHints.some(hint=>hint.href.endsWith('default_volume_tables.xml')&&!hint.targetObservedInReport)));
    const directory=temporary();try{const file=path.join(directory,'corrupted.json');
      const bytes=fs.readFileSync(process.env.AUDIO_VENDOR_REPORT);bytes[0]=32;fs.writeFileSync(file,bytes);
      const ledger=[];await assert.rejects(verifyVendorReport(file,ledger),/hash differs/);assert.equal(ledger.length,1);
    }finally{fs.rmSync(directory,{recursive:true,force:true});}
  });
