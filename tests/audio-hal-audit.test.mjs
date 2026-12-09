import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {spawnSync} from 'node:child_process';
import {closedGates,imagePath,parseDebugfsStat,readDebugfs,parseListing,textEvidence,requireHosted,verifyRomSelection,collectVendorSurface,captureInput,sha256} from '../scripts/audio-hal-audit.mjs';
test('audio collector refuses local/self-hosted/foreign contexts before operational I/O',()=>{
 const env={GITHUB_ACTIONS:'true',RUNNER_OS:'Linux',RUNNER_ENVIRONMENT:'github-hosted',GITHUB_REPOSITORY:'lyanteo/vayu-miui-a10',GITHUB_RUN_ID:'1',GITHUB_SHA:'a'.repeat(40)};
 requireHosted(env,'linux','x64');for(const override of[{RUNNER_ENVIRONMENT:'self-hosted'},{GITHUB_REPOSITORY:'other/repo'},{GITHUB_RUN_ID:'0'}])assert.throws(()=>requireHosted({...env,...override},'linux','x64'));
 assert.throws(()=>requireHosted(env,'android','arm64'));
 const child=spawnSync(process.execPath,['scripts/audio-hal-audit.mjs'],{cwd:new URL('..',import.meta.url),env:{...process.env,GITHUB_ACTIONS:''},encoding:'utf8'});assert.equal(child.status,1);assert.match(child.stderr,/GitHub-hosted/);
});
test('debugfs requests preserve HIDL names and reject syntax/traversal aliases',()=>{
  assert.equal(imagePath('/bin/hw/android.hardware.audio@6.0-service'),'/bin/hw/android.hardware.audio@6.0-service');
  assert.equal(parseDebugfsStat('Inode: 7 Type: directory Mode: 040755'), 'directory');
  assert.equal(parseDebugfsStat('debugfs: File not found by ext2_lookup',true), null);
  assert.equal(parseDebugfsStat('stat: File not found by ext2_lookup',true), null);
  assert.throws(()=>readDebugfs(()=>Buffer.from('debugfs: Permission denied'),'cat','/etc/audio.xml',128),/Unrecognized debugfs error/);
  for(const value of['debugfs: Permission denied','debugfs: File not found by ext2_lookup','garbage'])assert.throws(()=>parseDebugfsStat(value),/debugfs|Unrecognized/);
  for(const value of['/etc/../data','/etc/./x','/etc//x','/etc/"x','/etc/x\ncat /data','etc/x','/etc/x\\'])assert.throws(()=>imagePath(value));
 const rows=parseListing('/2/040755/0/0/./4096/\n/3/100644/0/0/audio_policy_configuration.xml/64/\n');assert.equal(rows.length,1);assert.equal(rows[0].bytes,64);
  assert.throws(()=>parseListing('/3/100644/0/0/file/not-a-size/'));assert.throws(()=>parseListing('/3/100644/0/0/evil"/4/'));
 for(const value of['','debugfs could not open image','unparsed\n/3/100644/0/0/audio.xml/4/'])assert.throws(()=>parseListing(value));
});
test('audio config diagnostics retain full hashes before clipping without claiming XML or include success',()=>{
 const source=Buffer.from('<!DOCTYPE audio>\n<xi:include href="other.xml"/>\n<audio '+ 'x'.repeat(1600)+'>');const row=textEvidence(source);
 assert.equal(row.entityDeclarations,true);assert.deepEqual(row.includes,['other.xml']);assert.equal(row.matches.at(-1).truncated,true);
 assert.ok(row.matches.at(-1).bytes>1600);assert.equal(row.matches.at(-1).sha256.length,64);assert.equal(row.xmlParsed,false);assert.equal(row.schemaValidated,false);assert.equal(row.includeTargetsResolved,false);
 const capped=textEvidence(Buffer.from('audio\n'.repeat(100)));assert.equal(capped.totalMatches,100);assert.equal(capped.matches.length,48);assert.equal(capped.capped,true);
 assert.throws(()=>textEvidence(Buffer.from([255])));assert.throws(()=>textEvidence(Buffer.from('audio\0')));assert.throws(()=>textEvidence(Buffer.alloc(256*1024+1)));
});
test('fixed ROM identity, failed pin ledger and every readiness gate stay separate from collection',async()=>{
  const bytes=fs.readFileSync(new URL('../roms.json',import.meta.url));assert.equal(verifyRomSelection(bytes).length,2);
  assert.throws(()=>verifyRomSelection(Buffer.from(bytes.toString().replace('raphael','vayu'))));assert.ok(Object.values(closedGates()).every(x=>x===false));
  const file=new URL('../roms.json',import.meta.url),ledger=[];
  await assert.rejects(captureInput(file.pathname,'0'.repeat(64),1024,ledger));
  assert.equal(ledger.length,1);assert.equal(ledger[0].path,file.pathname);assert.equal(ledger[0].bytes>0,true);
  assert.equal(ledger[0].limit,1024);assert.match(ledger[0].sha256,/^[a-f0-9]{64}$/);
});
function surfaceFixture(change=()=>{}){
 const arm64=Buffer.alloc(64);arm64.write('ELF',1);arm64[0]=0x7f;arm64[4]=2;arm64[5]=1;arm64.writeUInt16LE(183,18);
 const members=new Map([
  ['/etc/audio_policy_configuration.xml',{inode:10,mode:'100644',bytes:Buffer.from('<audio_policy_configuration version="1.0"/>')}],
   ['/etc/vintf/manifest.xml',{inode:11,mode:'100644',bytes:Buffer.from('<manifest><name>android.hardware.audio</name></manifest>')}],
   ['/bin/hw/android.hardware.audio.service',{inode:12,mode:'100755',bytes:arm64}],
   ['/lib64/hw/audio.primary.default.so',{inode:13,mode:'100644',bytes:arm64}],
   ['/lib64/soundfx/libaudioeffect.so',{inode:14,mode:'100644',bytes:arm64}],
 ]);
 change(members);const requests=[],retained=new Map(),omissions=[];
 const result={role:'base',files:[],elf:[],links:[],missingDirectories:[]};
 const read=(request,limit)=>{
  requests.push(request);const space=request.indexOf(' '),op=request.slice(0,space),member=request.slice(space+1);
  if(op==='stat')return Buffer.from(members.has(member)?`Inode: ${members.get(member).inode} Type: regular Size: ${members.get(member).bytes.length}`:'Inode: 2 Type: directory');
  if(op==='ls'){
   assert.ok(member.startsWith('-p '));const dir=member.slice(3);
   return Buffer.from('/2/040755/0/0/./4096/\n'+[...members].filter(([name])=>name.slice(0,name.lastIndexOf('/'))===dir)
    .map(([name,row])=>`/${row.inode}/${row.mode}/0/0/${name.slice(name.lastIndexOf('/')+1)}/${row.bytes.length}/`).join('\n')+'\n');
  }
  assert.equal(op,'cat');assert.ok(members.get(member).bytes.length<limit);return members.get(member).bytes;
 };
 const retain=(name,value)=>{assert.equal(retained.has(name),false);const bytes=Buffer.from(value);retained.set(name,bytes);return{file:name,bytes:bytes.length,sha256:sha256(bytes)};};
 return {result,requests,retained,omissions,run:()=>collectVendorSurface(result,{read,retain,omissions,
  inspectElf:raw=>{assert.ok(retained.has(raw.file));return Buffer.from(' (NEEDED) Shared library: [libaudio.so]\n');}})};
}
test('real surface collector retains selected bytes, ABI and direct dependencies through inert image/tool adapters',()=>{
 const fixture=surfaceFixture(),result=fixture.run();assert.equal(fixture.omissions.length,0);assert.equal(result.files.length,2);
  assert.equal(result.elf.length,3);assert.ok(Object.values(result.coverage).every(Boolean));assert.equal(result.optionalCoverage.soundfxObserved,true);assert.equal(result.surfaceComplete,true);
 assert.deepEqual(result.elf[0].needed,['libaudio.so']);assert.equal(result.elf[0].abi,'ARM64');
 assert.equal(result.elf[0].providerClosureValidated,false);
 assert.ok(fixture.requests.every(request=>/^(?:stat |ls -p |cat )\//.test(request)));
 for(const row of result.files)assert.equal(sha256(fixture.retained.get(row.raw.file)),row.sha256);
});
test('selected symlinks, absent policy and truncated reads cannot produce complete audio surface evidence',()=>{
 const linked=surfaceFixture(members=>{members.get('/etc/audio_policy_configuration.xml').mode='120777';});linked.run();
 assert.ok(linked.omissions.some(row=>row.reason==='selected symlink target not resolved'));
  assert.equal(linked.result.coverage.audioPolicyTextObserved,false);assert.equal(linked.result.surfaceComplete,false);assert.equal(linked.requests.includes('cat /etc/audio_policy_configuration.xml'),false);
  const empty=surfaceFixture(members=>members.clear());empty.run();assert.equal(empty.omissions.length,4);assert.equal(empty.result.surfaceComplete,false);
 assert.ok(Object.values(empty.result.coverage).every(value=>value===false));
 const invalid=surfaceFixture(members=>{members.get('/lib64/hw/audio.primary.default.so').bytes=Buffer.alloc(1);});
 assert.throws(()=>invalid.run(),/Truncated audio ELF/);
});
