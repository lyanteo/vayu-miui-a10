import fs from 'node:fs';
import path from 'node:path';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {execFileSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';

const project=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..');
export const sha256=b=>createHash('sha256').update(b).digest('hex');
export const ROMS=Object.freeze({
 donor:{device:'raphael',android:'10',version:'V12.0.6.0.QFKMIXM',md5:'07255317488e52a0962470a8e2622475',
  archiveSha256:'a62da1906f49eff0bbea7c992a75742577e7681f2b2d497fba44ca8ee549dd56',vendorSha256:'ac4088c33d9002a586a7e9fdc7435789cc7f401ded48f66c8424d9755ca93b42'},
 base:{device:'vayu',android:'11',version:'V12.0.6.0.RJUMIXM',md5:'eccd7da42b35f027c314b508d4675e31',
  archiveSha256:'f719ac40851716032ed5ae85a073537511839603ddb8b926ba854ce772439339',vendorSha256:'92f2b01b76aece17a86f3f20a8c3ea3c5b27863f0e3074a4210110ee44b69dbd'},
});
export function closedGates(){return {actualDonorFrameworkInspected:false,fullAudioProviderClosureValidated:false,
 audioFactoryCompatibilityValidated:false,audioPolicySchemaValidated:false,routingValidated:false,
 audioServiceExecuted:false,audioHardwareTested:false,installedInRom:false,readyToPackage:false,readyToFlash:false,deviceBootTested:false};}
export function requireHosted(env=process.env,platform=process.platform,arch=process.arch){
 assert.ok(platform==='linux'&&arch==='x64'&&env.GITHUB_ACTIONS==='true'&&env.RUNNER_OS==='Linux'
  &&env.RUNNER_ENVIRONMENT==='github-hosted'&&env.GITHUB_REPOSITORY==='lyanteo/vayu-miui-a10'
  &&/^[1-9][0-9]*$/.test(env.GITHUB_RUN_ID??'')&&/^[a-f0-9]{40}$/.test(env.GITHUB_SHA??''),
 'Audio image audit requires exact GitHub-hosted Linux x64 repository');
}
export function imagePath(value){
 assert.ok(typeof value==='string'&&/^\/[A-Za-z0-9_.@+/-]+$/.test(value)&&!value.split('/').includes('..')
   &&!value.split('/').includes('.')&&!value.includes('//'),'Unsafe audio image path');return value;
}
export function parseDebugfsStat(text,allowMissing=false){
 assert.ok(typeof text==='string'&&Buffer.byteLength(text)<=64*1024,'Audio stat output cap');
 const trimmed=text.trim();
 if(allowMissing&&/^(?:debugfs:\s*)?(?:stat:\s*)?File not found by ext2_lookup(?:\s+.*)?$/i.test(trimmed))return null;
 assert.ok(!/^debugfs\s*:/im.test(text),'Unrecognized debugfs stat error');
 const match=text.match(/^\s*Inode:\s*\d+\s+Type:\s*(directory|regular|symlink)\b/m);
 assert.ok(match,'Unrecognized debugfs stat output');return match[1];
}
export function readDebugfs(read,operation,target,limit){
 assert.ok(['stat','ls','cat'].includes(operation),'Unsupported debugfs operation');imagePath(target);
 assert.ok(Number.isSafeInteger(limit)&&limit>0&&limit<=32*1024*1024+1,'Audio debugfs read cap');
 const request=operation==='ls'?`ls -p ${target}`:`${operation} ${target}`,bytes=read(request,limit);
 assert.ok(Buffer.isBuffer(bytes),'Audio adapter must return a Buffer');assert.ok(bytes.length<=limit,'Audio debugfs read exceeded cap');
 assert.ok(!/^\s*(?:debugfs|stat|ls|cat)\s*:/im.test(bytes.toString()),'Unrecognized debugfs error');return bytes;
}
export function parseListing(text){
 assert.ok(Buffer.byteLength(text)<=2*1024*1024,'Audio directory listing cap');
 const lines=text.split('\n').filter(x=>x.trim()!=='');
 assert.ok(lines.length>0&&lines.every(x=>x.startsWith('/')),'Missing or unrecognized audio directory listing');
 return lines.flatMap(line=>{
  const x=line.split('/');assert.ok(x.length===8&&/^\d+$/.test(x[1])&&/^[0-7]+$/.test(x[2])
   &&/^\d+$/.test(x[3])&&/^\d+$/.test(x[4])&&/^\d*$/.test(x[6]),'Malformed audio directory entry');
  if(['.','..',''].includes(x[5])||Number(x[1])===0)return[];
  imagePath('/'+x[5]);assert.ok(!x[5].includes('/'),'Invalid audio basename');
  const row={name:x[5],inode:Number(x[1]),mode:parseInt(x[2],8),uid:Number(x[3]),gid:Number(x[4]),bytes:x[6]===''?null:Number(x[6])};
  assert.ok(Object.values(row).filter(v=>typeof v==='number').every(Number.isSafeInteger),'Unsafe listing integer');return[row];
 });
}
export function collectVendorSurface(result,{read,retain,inspectElf,omissions}){
 const dirs=['/etc','/etc/audio','/etc/vintf','/etc/vintf/manifest','/etc/init','/bin/hw','/lib/hw','/lib64/hw','/lib/soundfx','/lib64/soundfx'];
 result.selectedDirectories=dirs;
 for(const directory of dirs){
  imagePath(directory);const metadata=readDebugfs(read,'stat',directory,2*1024*1024).toString();
  const directoryType=parseDebugfsStat(metadata,true);
  if(directoryType===null){
   result.missingDirectories.push({path:directory,stat:retain(`${result.role}-${sha256(directory)}-missing.txt`,metadata)});
   if(['/etc','/etc/vintf','/etc/init','/bin/hw','/lib/hw','/lib64/hw'].includes(directory))
    omissions.push({role:result.role,path:directory,reason:'required selected directory missing or non-directory'});
   continue;
  }
  assert.equal(directoryType,'directory',`Audio path is not a directory: ${directory}`);
  const listing=readDebugfs(read,'ls',directory,2*1024*1024),rows=parseListing(listing.toString());
  retain(`${result.role}-${sha256(directory)}-listing.txt`,listing);
  for(const row of rows){
   const member=imagePath(directory+'/'+row.name),kind=row.mode&0xf000;
   const isConfig=directory.startsWith('/etc')&&/\.(xml|conf|rc)$/i.test(row.name)
    &&(/audio|mixer|sound|effect|policy/i.test(row.name)||directory.includes('vintf')||directory==='/etc/audio');
    const isElf=!directory.startsWith('/etc')&&((directory.endsWith('/soundfx')&&/\.so(?:\.\d+)*$/i.test(row.name))||/audio|effect|soundtrigger/i.test(row.name));
   if(kind===0xa000){result.links.push({path:'/vendor'+member,metadata:row,selected:isConfig||isElf});
    if(isConfig||isElf)omissions.push({role:result.role,path:member,reason:'selected symlink target not resolved'});
    continue;
   }
   if(!isConfig&&!isElf)continue;
   if(kind!==0x8000){omissions.push({role:result.role,path:member,reason:'selected entry is not an ordinary file'});continue;}
   const limit=isConfig?256*1024:32*1024*1024;
   if(row.bytes===null||row.bytes>limit){omissions.push({role:result.role,path:member,reason:'missing size or per-file cap'});continue;}
   assert.ok(result.files.length+result.elf.length<192,'Audio selected member count cap');
    const bytes=readDebugfs(read,'cat',member,limit+1);assert.equal(bytes.length,row.bytes,'Audio image read length differs');
    const tag=result.role+'-'+sha256(member),statText=readDebugfs(read,'stat',member,2*1024*1024).toString();
    assert.equal(parseDebugfsStat(statText),'regular','Selected audio inode is not regular');
   assert.equal(Number(statText.match(/Inode:\s+(\d+)/)?.[1]),row.inode,'Audio listing/stat inode differs');
   assert.equal(Number(statText.match(/Size:\s+(\d+)/)?.[1]),row.bytes,'Audio listing/stat size differs');
   const stat=retain(tag+'-stat.txt',statText);
   if(isConfig){const content=textEvidence(bytes);result.files.push({path:'/vendor'+member,metadata:row,stat,...content,
    raw:retain(tag+'-text.txt',bytes)});
   }else{
    assert.ok(bytes.length>=20,'Truncated audio ELF header');
    assert.equal(bytes.subarray(0,4).toString('hex'),'7f454c46');assert.equal(bytes[5],1);const wide=bytes[4]===2;
    assert.ok([1,2].includes(bytes[4]));assert.equal(bytes.readUInt16LE(18),wide?183:40);
    const raw=retain(tag+'.elf',bytes),elf=inspectElf(raw),text=elf.toString();
    result.elf.push({path:'/vendor'+member,metadata:row,stat,bytes:bytes.length,sha256:sha256(bytes),abi:wide?'ARM64':'ARM32',
     needed:[...text.matchAll(/\(NEEDED\)\s+Shared library: \[([^\]]+)\]/g)].map(x=>x[1]),
     rawElf:raw,rawReadelf:retain(tag+'-readelf.txt',elf),providerClosureValidated:false});
   }
  }
 }
  result.coverage={audioServiceObserved:result.elf.some(row=>row.path.startsWith('/vendor/bin/hw/')&&/audio/i.test(row.path)),
   audioModuleObserved:result.elf.some(row=>/\/lib(?:64)?\/hw\//.test(row.path)&&/audio/i.test(row.path)),
   audioPolicyTextObserved:result.files.some(row=>/audio_policy_configuration[^/]*\.xml$/.test(row.path)),
   vintfTextObserved:result.files.some(row=>row.path.startsWith('/vendor/etc/vintf/'))};
  result.optionalCoverage={soundfxObserved:result.elf.some(row=>/\/lib(?:64)?\/soundfx\//.test(row.path))};
  for(const [key,observed]of Object.entries(result.coverage))if(!observed)omissions.push({role:result.role,reason:'required surface absent: '+key});
  result.surfaceComplete=Object.values(result.coverage).every(Boolean)&&result.missingDirectories.every(row=>!['/etc','/etc/vintf','/etc/init','/bin/hw','/lib/hw','/lib64/hw'].includes(row.path));
  return result;
}
export function textEvidence(bytes){
 assert.ok(Buffer.isBuffer(bytes)&&bytes.length<=256*1024,'Audio text cap');
 const text=new TextDecoder('utf-8',{fatal:true}).decode(bytes);assert.ok(!text.includes('\0'),'Audio text contains NUL');
 const lines=text.split(/\r?\n/),matches=[];let total=0;
 for(let i=0;i<lines.length;i++)if(/audio|mixer|soundtrigger|effects|<route\b|<module\b|<xi:include\b/i.test(lines[i])){
  total++;if(matches.length<48){const full=Buffer.from(lines[i]);matches.push({line:i+1,text:lines[i].slice(0,768),
   bytes:full.length,sha256:sha256(full),truncated:lines[i].length>768});}
 }
 const entityDeclarations=/<!DOCTYPE|<!ENTITY/i.test(text);
 const includes=[...text.matchAll(/<xi:include\b[^>]*\bhref=["']([^"']+)["']/g)].map(x=>x[1]);
 return {bytes:bytes.length,sha256:sha256(bytes),matches,totalMatches:total,capped:total>48,entityDeclarations,
  includes:includes.slice(0,64),includesCapped:includes.length>64,includeTargetsResolved:false,xmlParsed:false,schemaValidated:false};
}
export function verifyRomSelection(bytes){
 assert.equal(sha256(bytes),'499ad8e367f2a6f099c7e0dbc2dce1c8fa7b95e5045c652e95d7dc338ad3c863');
 const rows=JSON.parse(bytes);assert.equal(rows.length,2);
 for(const[role,pin]of Object.entries(ROMS)){const matches=rows.filter(x=>x.role===role);assert.equal(matches.length,1);
  for(const key of ['device','android','version','md5'])assert.equal(matches[0][key],pin[key]);}return rows;
}
function regular(filename,limit){
 assert.ok(path.isAbsolute(filename)&&path.resolve(filename)===filename&&!/^\/(dev|proc|sys)(\/|$)/.test(filename));
 let current='/';const parts=filename.split('/').filter(Boolean);
 for(let i=0;i<parts.length;i++){current=path.join(current,parts[i]);const s=fs.lstatSync(current);
  assert.ok(!s.isSymbolicLink()&&(i===parts.length-1?s.isFile()&&s.nlink===1&&s.size<=limit:s.isDirectory()),'Ordinary bounded audio input required');}
 return fs.statSync(filename);
}
async function inputHash(filename,limit){
 const before=regular(filename,limit),fd=fs.openSync(filename,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW);
 const digest=createHash('sha256');let size=0;
 try{const opened=fs.fstatSync(fd);assert.equal(opened.dev,before.dev);assert.equal(opened.ino,before.ino);
  for await(const chunk of fs.createReadStream(filename,{fd,autoClose:false})){size+=chunk.length;assert.ok(size<=limit);digest.update(chunk);}
  const after=regular(filename,limit);for(const key of ['dev','ino','size','mtimeMs','ctimeMs'])assert.equal(after[key],before[key]);
  }finally{fs.closeSync(fd);}return{path:filename,limit,bytes:size,sha256:digest.digest('hex')};
}
export async function captureInput(filename,expected,limit,ledger){
 const row=await inputHash(filename,limit);ledger.push(row);if(expected)assert.equal(row.sha256,expected,filename);return row;
}
export async function main(mode='collect'){
 requireHosted();assert.equal(process.cwd(),project);assert.equal(process.env.GITHUB_WORKSPACE,project);
 assert.equal(fs.realpathSync(project),project);const temporary=process.env.RUNNER_TEMP;
 assert.ok(path.isAbsolute(temporary)&&fs.realpathSync(temporary)===temporary&&fs.lstatSync(temporary).isDirectory());
 const roms=verifyRomSelection(fs.readFileSync(project+'/roms.json'));
 const extractor=createHash('sha256').update(fs.readFileSync(project+'/scripts/audit.mjs')).update(fs.readFileSync(project+'/scripts/cache.mjs')).digest('hex');
 if(mode==='cache-keys'){
  assert.ok(process.env.GITHUB_OUTPUT);fs.appendFileSync(process.env.GITHUB_OUTPUT,`donor_md5=${ROMS.donor.md5}\nbase_md5=${ROMS.base.md5}\nextractor=${extractor}\n`);return;
 }
 assert.equal(mode,'collect');const out=path.join(temporary,`audio-hal-audit-${process.env.GITHUB_RUN_ID}`);fs.mkdirSync(out,{mode:0o700});
 const outIdentity=fs.statSync(out),evidence=path.join(out,'evidence');fs.mkdirSync(evidence,{mode:0o700});
 const report={schema:1,run:process.env.GITHUB_RUN_ID,status:'collecting',scope:'fixed-stock-vendor-audio-surface-only',
  roles:[],inputIntegrity:[],errors:[],omissions:[],gates:closedGates(),historicalNeverallow:[5350,16,8],
  limitations:['Donor system audioserver/libaudiohal and effective namespaces are not inspected.',
   'Direct DT_NEEDED/header/version text observations are not complete symbol/provider closure.',
   'Text matches and declared XML includes are not XML parsing, include resolution, schema or routing proof.',
   'No service, HIDL call, audio driver, Android init or hardware is executed.']};
 const ledger=[];let evidenceBytes=0,count=0;
 const checkRoot=()=>{const s=fs.lstatSync(out);assert.ok(s.isDirectory()&&!s.isSymbolicLink()&&s.dev===outIdentity.dev&&s.ino===outIdentity.ino);};
 const write=(name,bytes)=>{checkRoot();assert.ok(/^[a-zA-Z0-9_.-]+$/.test(name));bytes=Buffer.from(bytes);
  evidenceBytes+=bytes.length;assert.ok(evidenceBytes<=512*1024*1024&&++count<=1000,'Audio evidence cap');
  const filename=path.join(evidence,name);fs.writeFileSync(filename,bytes,{flag:'wx',mode:0o600});
  assert.ok(fs.readFileSync(filename).equals(bytes));return{file:name,bytes:bytes.length,sha256:sha256(bytes)};};
  const capture=(filename,expected,limit)=>captureInput(filename,expected,limit,ledger);
 const command=(tool,args,maxBuffer=2*1024*1024)=>execFileSync(tool,args,{maxBuffer,timeout:30000,env:{...process.env,LC_ALL:'C'},stdio:['ignore','pipe','pipe']});
 try{
  await capture(project+'/roms.json','499ad8e367f2a6f099c7e0dbc2dce1c8fa7b95e5045c652e95d7dc338ad3c863',1024);
  for(const member of ['scripts/audio-hal-audit.mjs','scripts/audit.mjs','scripts/cache.mjs','.github/workflows/audio-hal-audit.yml'])await capture(project+'/'+member,null,1024*1024);
  for(const rom of roms){
   const pin=ROMS[rom.role],dir=path.join(project,'.rom-cache/vendor',rom.md5,extractor),image=path.join(dir,'vendor.img');
   await capture(dir+'/ready.json',null,16384);const ready=JSON.parse(fs.readFileSync(dir+'/ready.json'));
   assert.ok(ready.schema===1&&ready.md5===rom.md5&&ready.extractor===extractor&&ready.sha256===pin.vendorSha256);
   await capture(dir+'/metadata/source.json',null,16384);const source=JSON.parse(fs.readFileSync(dir+'/metadata/source.json'));
   for(const key of ['role','device','android','version','md5'])assert.equal(source[key],rom[key]);assert.equal(source.sha256,pin.archiveSha256);
   await capture(image,pin.vendorSha256,4*1024*1024*1024);
   const result={role:rom.role,device:rom.device,version:rom.version,vendorSha256:pin.vendorSha256,files:[],elf:[],links:[],missingDirectories:[]};report.roles.push(result);
   collectVendorSurface(result,{read:(request,limit)=>command('debugfs',['-R',request,image],limit),retain:write,
    inspectElf:raw=>command('readelf',['--wide','--file-header','--dynamic','--version-info',path.join(evidence,raw.file)],4*1024*1024),
    omissions:report.omissions});
  }
  report.status=report.omissions.length?'blocked-audio-surface-collection-incomplete':'audio-vendor-surface-collected-compatibility-unproved';
 }catch(error){report.errors.push(String(error.message).slice(0,1500));report.status='blocked-audio-surface-collection';}
  for(const before of ledger){try{const after=await inputHash(before.path,before.limit);const unchanged=before.bytes===after.bytes&&before.sha256===after.sha256;
  report.inputIntegrity.push({...before,unchanged});if(!unchanged)report.errors.push('Input drift: '+before.path);
 }catch(error){report.inputIntegrity.push({...before,unchanged:false,error:String(error.message).slice(0,512)});report.errors.push('Input recheck failed: '+before.path);}}
 if(report.errors.length)report.status='blocked-audio-surface-collection';
 checkRoot();const reportBytes=Buffer.from(JSON.stringify(report,null,2)+'\n');assert.ok(reportBytes.length<=2*1024*1024,'Audio report cap');
 const summary=Buffer.from(`Audio audit: ${report.status}\nRoles: ${report.roles.length}; errors: ${report.errors.length}; omissions: ${report.omissions.length}.\nAudio compatibility, routing, hardware, package and boot gates remain false.\n`);
  const commit=(name,bytes)=>{checkRoot();bytes=Buffer.from(bytes);assert.ok(bytes.length<=2*1024*1024,'Audio output cap');const file=path.join(out,name);fs.writeFileSync(file,bytes,{flag:'wx',mode:0o600});const stat=regular(file,2*1024*1024);assert.ok(fs.readFileSync(file).equals(bytes));checkRoot();return{file:name,bytes:bytes.length,sha256:sha256(bytes),dev:stat.dev,ino:stat.ino};};
  const a=commit('summary.md',summary),b=commit('audio-hal-audit.json',reportBytes);checkRoot();
  for(const r of[a,b]){const s=regular(path.join(out,r.file),2*1024*1024);assert.equal(s.dev,r.dev);assert.equal(s.ino,r.ino);assert.equal(sha256(fs.readFileSync(path.join(out,r.file))),r.sha256);}
  const completion=commit('completion.json',Buffer.from(JSON.stringify({schema:1,status:report.status,outputs:[a,b],compatibilityValidated:false})+'\n'));
  const completionBytes=fs.readFileSync(path.join(out,completion.file));assert.equal(sha256(completionBytes),completion.sha256);assert.equal(JSON.parse(completionBytes).outputs.length,2);
  if(process.env.GITHUB_OUTPUT)fs.appendFileSync(process.env.GITHUB_OUTPUT,'pair_verified=true\n');
 console.log(summary.toString());if(report.errors.length||report.omissions.length)process.exitCode=1;
}
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url))main(process.argv[2]??'collect').catch(error=>{console.error(String(error.message).slice(0,1500));process.exitCode=1;});
