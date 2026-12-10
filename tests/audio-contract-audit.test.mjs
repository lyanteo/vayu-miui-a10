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
  BASELINE,SOURCE_PINS,DONOR,BASE_VENDOR,VENDOR_REPORT,CLOSED_GATES,sha256,
  assertHosted,verifyPinnedSource,verifyCollectorSelf,verifyVendorReport,implementation,
  vendorContractObservations,includeHint,dynamicSymbols,parseElfEvidence,
  compareFrameworkContracts,collectFrameworkSurface,collectVendorContractTargets,
  decodeDebugfs,validatePlan,reconstructFromChild,evidenceWriter,commitReport,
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
      else if([...members.keys()].some(name=>name.startsWith(target+'/')))bytes=Buffer.from('Inode: 2 Type: directory Size: 4096');
      else return null;
    }else if(operation==='ls'){
      bytes=Buffer.from('/2/040755/0/0/./4096/\n'+[...members].filter(([name])=>path.posix.dirname(name)===target)
        .map(([name,row])=>`/${row.inode}/100644/0/0/${path.posix.basename(name)}/${row.bytes.length}/`).join('\n')+'\n');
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

function vendorFixture(change=()=>{}){
  const report=reportFixture(),contract=vendorContractObservations(report),members=new Map();let inode=20;
  for(const row of report.roles[0].elf)members.set(row.path.slice('/vendor'.length),{inode:inode++,bytes:elf(row.abi)});
  members.set('/etc/audio_policy_configuration.xml',{inode:inode++,bytes:Buffer.from('<audioPolicyConfiguration><xi:include href="default_volume_tables.xml"/></audioPolicyConfiguration>')});
  members.set('/etc/audio/audio_policy_configuration.xml',{inode:inode++,bytes:Buffer.from('<audioPolicyConfiguration><xi:include href="/vendor/etc/default_volume_tables.xml"/></audioPolicyConfiguration>')});
  members.set('/etc/default_volume_tables.xml',{inode:inode++,bytes:Buffer.from('<volumes/>')});
  for(const row of contract.policyRoots)row.sha256=sha256(members.get(row.path.slice('/vendor'.length)).bytes);
  change(members,contract);const adapter=adapters(members);
  return {...adapter,run:()=>collectVendorContractTargets({...adapter,contract,parseReadelf,inspect:()=>readelf()})};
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
