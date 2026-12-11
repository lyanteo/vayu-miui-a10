import fs from 'node:fs';
import path from 'node:path';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {execFileSync, spawn, spawnSync as syncSpawn} from 'node:child_process';
import {fileURLToPath, pathToFileURL} from 'node:url';
import {createBrotliDecompress} from 'node:zlib';
import {Transform} from 'node:stream';
import {pipeline} from 'node:stream/promises';

const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const hostedProject = '/home/runner/work/vayu-miui-a10/vayu-miui-a10';
const hostedTemp = '/home/runner/work/_temp';
const vendorRelative = 'audio-contract-input/audio-hal-audit.json';
export const BASELINE = '9RMWkr';
export const SOURCE_PINS = Object.freeze([
  {path:'roms.json', bytes:633, sha256:'499ad8e367f2a6f099c7e0dbc2dce1c8fa7b95e5045c652e95d7dc338ad3c863'},
  {path:'scripts/cache.mjs', bytes:4227, sha256:'cc36148f9826bfa07b8074831902810d04e3a467169149258e2306250acf00b9'},
  {path:'scripts/audit.mjs', bytes:12943, sha256:'eb2632c74131f37a40b1da150220ac9bf6acee611175f17f6cc8c98c6239021d'},
  {path:'scripts/native-audit.mjs', bytes:15443, sha256:'272b7b3499629d84038b00a4a260c47394a9346c78fbd1b5258ad67c8933c550'},
  {path:'scripts/stream-ota.mjs', bytes:3293, sha256:'aef2e654f6847b0b54a4bf36a60e2e47942f8fd25b0d5169067c5f9421de124d'},
  {path:'scripts/audio-hal-audit.mjs', bytes:18065, sha256:'fb87bfe878de82736f79f51c3bd33992856bf5f8e9d29778b3061bbcf7208aa6'},
]);
export const DONOR = Object.freeze({
  role:'donor', device:'raphael', android:'10', version:'V12.0.6.0.QFKMIXM',
  md5:'07255317488e52a0962470a8e2622475',
  archiveSha256:'a62da1906f49eff0bbea7c992a75742577e7681f2b2d497fba44ca8ee549dd56',
  systemSha256:'dc042ad0f776723b6ff117e368545456a6c77978ba99faa7e761c3ffaec404f6',
});
export const VENDOR_REPORT = Object.freeze({run:'48338253327', bytes:827573,
  sha256:'7e48cd2e34a3d84babb9ec9b44773bd78928b2a05f3dd015c71415e03c85ec2a'});
export const BASE_VENDOR = Object.freeze({device:'vayu',version:'V12.0.6.0.RJUMIXM',
  md5:'eccd7da42b35f027c314b508d4675e31',
  archiveSha256:'f719ac40851716032ed5ae85a073537511839603ddb8b926ba854ce772439339',
  vendorSha256:'92f2b01b76aece17a86f3f20a8c3ea3c5b27863f0e3074a4210110ee44b69dbd'});
export const LIMITS = Object.freeze({
  archiveBytes:8*1024**3, imageBytes:8*1024**3, transferBytes:4*1024**2,
  transferOperations:65536, transferWriteBytes:16*1024**3,
  readelfBytes:4*1024**2, elfBytes:32*1024**2, textBytes:512*1024,
  listingBytes:512*1024, selectedElfFiles:32, selectedTextFiles:64,
  readBytes:128*1024**2, imageOperations:800, evidenceBytes:256*1024**2,
  evidenceFiles:512, outputBytes:2*1024**2, summaryBytes:4096,
  textLineBytes:768, textMatches:48, stringBytes:512, stringMatches:64,
  commandTimeoutMs:30000, extractTimeoutMs:40*60*1000, childReapMs:5000,
  stderrBytes:64*1024,
});
export const CLOSED_GATES = Object.freeze({
  actualDonorFrameworkInspected:false, fullAudioProviderClosureValidated:false,
  audioFactoryCompatibilityValidated:false, audioPolicySchemaValidated:false,
  routingValidated:false, audioServiceExecuted:false, audioHardwareTested:false,
  installedInRom:false, readyToPackage:false, readyToFlash:false, deviceBootTested:false,
});
export const OPTIONAL_PROPERTY_PATHS = Object.freeze([
  '/system/default.prop','/default.prop','/prop.default',
  '/system/product/build.prop','/system/product/etc/prop.default','/system/etc/prop.default',
]);
export const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
const diagnostic = error => String(error?.message ?? error).slice(0, 1500);
const tools = Object.freeze({debugfs:'/usr/sbin/debugfs', readelf:'/usr/bin/readelf', unzip:'/usr/bin/unzip'});
const commandEnv = Object.freeze({PATH:'/usr/bin:/bin', LC_ALL:'C', LANG:'C', TZ:'UTC'});

function regular(filename, limit) {
  assert.ok(path.isAbsolute(filename) && path.resolve(filename) === filename
    && !/^\/(dev|proc|sys)(\/|$)/.test(filename), 'Unsafe ordinary input path');
  assert.equal(fs.realpathSync(filename), filename, 'Input path aliases another path');
  const stat = fs.lstatSync(filename);
  assert.ok(stat.isFile() && !stat.isSymbolicLink() && stat.nlink === 1
    && Number.isSafeInteger(stat.size) && stat.size <= limit, 'Ordinary bounded input required');
  return stat;
}
export async function captureInput(filename, pin, limit, ledger = []) {
  const before = regular(filename, limit), fd = fs.openSync(filename, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
  const digest = createHash('sha256'), md5 = createHash('md5');
  let bytes = 0;
  try {
    const opened = fs.fstatSync(fd);
    assert.equal(opened.dev, before.dev); assert.equal(opened.ino, before.ino);
    for await (const chunk of fs.createReadStream(filename, {fd, autoClose:false})) {
      bytes += chunk.length; assert.ok(bytes <= limit, 'Input read bound exceeded');
      digest.update(chunk); md5.update(chunk);
    }
    const after = regular(filename, limit);
    for (const key of ['dev','ino','size','mtimeMs','ctimeMs']) assert.equal(after[key], before[key], 'Input changed while hashing');
  } finally { fs.closeSync(fd); }
  const row = {path:filename, limit, bytes, sha256:digest.digest('hex'), md5:md5.digest('hex')};
  ledger.push(row);
  if (pin?.sha256) assert.equal(row.sha256, pin.sha256, `Pinned hash differs: ${filename}`);
  if (pin?.bytes !== undefined) assert.equal(row.bytes, pin.bytes, `Pinned size differs: ${filename}`);
  if (pin?.md5) assert.equal(row.md5, pin.md5, `Pinned MD5 differs: ${filename}`);
  return row;
}
export async function verifyPinnedSource(root = project, ledger = []) {
  const rows = [];
  for (const pin of SOURCE_PINS) rows.push({...await captureInput(path.join(root,pin.path), pin, pin.bytes, ledger), verified:true});
  return rows;
}
export async function loadHelpers(root = project) {
  await verifyPinnedSource(root);
  // Authenticate the complete relative-import closure before loading any helper.
  const [native, ota, audio] = await Promise.all([
    import(pathToFileURL(path.join(root,'scripts/native-audit.mjs')).href),
    import(pathToFileURL(path.join(root,'scripts/stream-ota.mjs')).href),
    import(pathToFileURL(path.join(root,'scripts/audio-hal-audit.mjs')).href),
  ]);
  return {parseReadelf:native.parseReadelf, planFullOta:ota.planFullOta,
    reconstructStream:ota.reconstructStream, parseListing:audio.parseListing};
}
export async function verifyCollectorSelf(filename = fileURLToPath(import.meta.url), expected = process.env.AUDIO_CONTRACT_AUDIT_SCRIPT_SHA256, ledger = []) {
  assert.match(expected ?? '', /^[a-f0-9]{64}$/, 'Collector self hash pin required');
  return captureInput(filename, {sha256:expected}, 512*1024, ledger);
}
export function assertHosted(env = process.env, platform = process.platform, arch = process.arch) {
  assert.ok(platform === 'linux' && arch === 'x64' && env.GITHUB_ACTIONS === 'true'
    && env.RUNNER_OS === 'Linux' && env.RUNNER_ENVIRONMENT === 'github-hosted'
    && env.GITHUB_REPOSITORY === 'lyanteo/vayu-miui-a10'
    && /^[1-9][0-9]*$/.test(env.GITHUB_RUN_ID ?? '') && /^[a-f0-9]{40}$/.test(env.GITHUB_SHA ?? ''),
  'Audio framework audit requires exact GitHub-hosted Linux x64 repository');
}
function hostedBoundary() {
  assertHosted();
  assert.equal(project, hostedProject); assert.equal(process.cwd(), project);
  assert.equal(process.env.GITHUB_WORKSPACE, project); assert.equal(fs.realpathSync(project), project);
  assert.equal(process.env.RUNNER_TEMP, hostedTemp); assert.equal(fs.realpathSync(hostedTemp), hostedTemp);
  assert.ok(fs.lstatSync(hostedTemp).isDirectory());
}
export async function verifyVendorReport(filename, ledger = []) {
  filename=path.resolve(filename);
  const row = await captureInput(filename, VENDOR_REPORT, VENDOR_REPORT.bytes, ledger);
  const report = JSON.parse(fs.readFileSync(filename));
  assert.equal(report.schema, 1); assert.equal(report.run, VENDOR_REPORT.run);
  assert.equal(report.status, 'audio-vendor-surface-collected-compatibility-unproved');
  assert.deepEqual(report.errors, []); assert.deepEqual(report.omissions, []);
  assert.equal(report.inputIntegrity.length, 11); assert.ok(report.inputIntegrity.every(item => item.unchanged === true));
  assert.equal(Object.keys(report.gates).length, 11); assert.ok(Object.values(report.gates).every(value => value === false));
  assert.deepEqual(report.roles.map(role => [role.role,role.files.length,role.elf.length,role.surfaceComplete]),
    [['donor',36,71,true], ['base',66,77,true]]);
  for(const [role,pin] of [['donor',DONOR],['base',BASE_VENDOR]]) {
    const observed=report.roles.find(item=>item.role===role);
    assert.equal(observed.device,pin.device);assert.equal(observed.version,pin.version);
    if(role==='base')assert.equal(observed.vendorSha256,pin.vendorSha256);
  }
  return {...row, run:report.run, status:report.status,
    roles:report.roles.map(role=>({role:role.role,textFiles:role.files.length,elf:role.elf.length,surfaceComplete:role.surfaceComplete})),
    contract:vendorContractObservations(report)};
}
// Implementation filenames are corroborated by each ELF's own DT_NEEDED.
// Neither manifest declarations nor implementation presence prove registration.
export function implementation(row) {
  const match=row.path.match(/^\/vendor\/(lib|lib64)\/hw\/(android\.hardware\.audio(?:\.effect)?)@(\d+\.\d+)-impl\.so$/);
  if(!match)return null;
  assert.equal(row.abi,match[1]==='lib'?'ARM32':'ARM64','Implementation directory/ABI differs');
  assert.match(row.sha256,/^[a-f0-9]{64}$/);
  const dependency=`${match[2]}@${match[3]}.so`;
  return {path:row.path,sha256:row.sha256,abi:row.abi,family:match[2],version:match[3],
    dependency,ownInterfaceDependencyObserved:row.needed.includes(dependency),needed:[...row.needed],
    registrationProven:false,providerClosureValidated:false};
}
export function includeHint(source,href) {
  assert.ok(source.startsWith('/vendor/etc/'));safePath(source);
  if(typeof href!=='string'||!href||Buffer.byteLength(href)>512||href.includes(':')||href.includes('\\')
    ||href.includes('//')||href.split('/').some(x=>x==='.'||x==='..'))
    return {href,target:null,reason:'unsafe or nonlocal include hint'};
  const target=href.startsWith('/')?href:path.posix.join(path.posix.dirname(source),href);
  try{safePath(target);assert.ok(target.startsWith('/vendor/etc/'));}
  catch{return {href,target:null,reason:'include hint outside vendor etc or unsupported syntax'};}
  return {href,target};
}
export function vendorContractObservations(report) {
  const role=report.roles.find(row=>row.role==='base');assert.ok(role,'Base vendor evidence absent');
  const files=new Map(role.files.map(row=>[row.path,row]));
  assert.equal(files.size,role.files.length,'Duplicate vendor text path');
  const implementations=role.elf.map(implementation).filter(Boolean);
  assert.equal(new Set(implementations.map(row=>row.path)).size,implementations.length,'Duplicate implementation path');
  const services=role.elf.filter(row=>row.path.startsWith('/vendor/bin/hw/')&&/audio/.test(path.posix.basename(row.path)))
    .map(row=>({path:row.path,sha256:row.sha256,abi:row.abi,needed:[...row.needed],registrationProven:false}));
  const policyRoots=['/vendor/etc/audio_policy_configuration.xml','/vendor/etc/audio/audio_policy_configuration.xml']
    .map(target=>{const row=files.get(target);return {path:target,observed:!!row,sha256:row?.sha256??null,
      diagnosticLinesCapped:row?.capped??null,includesCapped:row?.includesCapped??null,
      includeHints:(row?.includes??[]).map(href=>{const hint=includeHint(target,href),observed=files.get(hint.target);
        return {...hint,targetObservedInReport:!!observed,targetSha256:observed?.sha256??null};})};});
  return {services,implementations,policyRoots,manifestUsedAsImplementation:false,donorFrameworkInspected:false,
    includeGraphValidated:false,policyRootSelected:false,interfaceRegistrationProven:false,
    providerClosureValidated:false,gates:{...CLOSED_GATES}};
}
// Preserve weak UND entries, visibility, versions and default versions. The
// accepted parser-2 strong/import/export result is cross-checked separately.
export function dynamicSymbols(text) {
  const lines=text.split('\n'),start=lines.findIndex(line=>/^Symbol table ['"]\.dynsym['"] contains \d+ entries:/.test(line));
  assert.ok(start>=0,'Missing dynamic symbol table');
  const count=Number(lines[start].match(/contains (\d+) entries:/)[1]);
  assert.ok(count>0&&count<=65536,'Dynamic symbol count bound');
  const rows=[];
  for(const line of lines.slice(start+1)) {
    if(!/^\s*\d+:/.test(line)) {if(rows.length)break;continue;}
    const match=line.match(/^\s*(\d+):\s+([0-9a-fA-F]+)\s+(\d+|0x[0-9a-fA-F]+)\s+(.+?)\s+(LOCAL|GLOBAL|WEAK|UNIQUE)\s+(DEFAULT|PROTECTED|HIDDEN|INTERNAL)\s+(\S+)(?:\s+(\S+))?(?:\s+\(\d+\))?\s*$/);
    assert.ok(match,'Unrecognized dynamic symbol row');
    const [,index,value,size,type,binding,visibility,section,rawName='']=match;
    assert.equal(Number(index),rows.length,'Dynamic symbol index differs');
    const parts=rawName.match(/^([^@]+)(@@?(.+))?$/);
    assert.ok(parts||(!rawName&&Number(index)===0),'Unrecognized dynamic symbol name');
    rows.push({index:Number(index),value,size:Number(size),type,binding,visibility,section,rawName,
      name:parts?.[1]??'',version:parts?.[3]??null,defaultVersion:!parts?.[2]||parts[2].startsWith('@@'),
      undefined:section==='UND'});
  }
  assert.equal(rows.length,count,'Truncated dynamic symbol table');
  return rows;
}
export function compareFrameworkContracts(framework,vendor) {
  const services=vendor.elf.filter(row=>row.path.startsWith('/vendor/bin/hw/')&&/audio/.test(row.path));
  const implementations=vendor.elf.map(implementation).filter(Boolean);
  const rows=framework.elf.flatMap(client=>client.needed.flatMap(name=>{
    const match=name.match(/^(android\.hardware\.audio(?:\.effect)?)@(\d+\.\d+)\.so$/);if(!match)return[];
    return [{client:{path:client.path,sha256:client.sha256,abi:client.abi},family:match[1],version:match[2],dependency:name,
      serviceCandidates:services.map(service=>({path:service.path,sha256:service.sha256,abi:service.abi,
        implementations:implementations.filter(item=>item.family===match[1]&&item.version===match[2]
          &&item.abi===service.abi&&item.ownInterfaceDependencyObserved),registrationProven:false})),
      binderCrossAbiValidated:false,compatibilityValidated:false}];
  }));
  return {kind:'direct-framework-interface-dependencies-vs-compiled-vendor-candidates',rows,
    frameworkInterfaceDependencyObserved:rows.length>0,manifestUsedAsImplementation:false,
    effectiveFactorySelected:false,providerClosureValidated:false,hidlWireCompatibilityValidated:false,
    note:'Client and remote service may have different ELF ABIs; implementation must match service ABI. Availability is not registration or Binder proof.'};
}
export function safePath(value) {
  assert.ok(typeof value === 'string' && (value==='/'||/^\/[A-Za-z0-9_.@+/-]+$/.test(value))
    && !value.includes('//') && !value.split('/').some(part => part === '.' || part === '..'), 'Unsafe system image path');
  return value;
}
// debugfs may traverse intermediate links in a path. Inspect each prefix only
// after its parent was observed as a directory; never request a descendant of
// a symlink. The fixed image is also authenticated before/after collection.
function imagePathInspector(read,retain,result,prefix='') {
  const provenance=new Map();
  return (target,optionalProperty=false)=>{
    safePath(target);const ancestors=['/'];
    for(const part of target.split('/').filter(Boolean))ancestors.push(path.posix.join(ancestors.at(-1),part));
    for(const component of ancestors) {
      const raw=read('stat',component,64*1024);if(raw===null)return null;
      const text=raw.toString(),match=text.match(/Inode:\s*(\d+)\s+Type:\s*(directory|regular|symlink)\b/);
      // Fragment Size is separate metadata. Require exactly one file Size field
      // with a complete numeric value on the same line, using horizontal space.
      const sizeLines=text.split(/\r?\n/).filter(line=>/\bSize[ \t]*:/.test(line)
        && !/^[ \t]*Fragment:[ \t]+Address:[ \t]*\d+[ \t]+Number:[ \t]*\d+[ \t]+Size:[ \t]*\d+[ \t]*$/.test(line));
      const sizeFields=sizeLines.flatMap(line=>[...line.matchAll(/\bSize[ \t]*:/g)]);
      const size=sizeLines.length===1?sizeLines[0].match(/\bSize[ \t]*:[ \t]*(\d+)[ \t]*$/):null;
      assert.ok(match&&sizeFields.length===1&&size,`Unrecognized image stat: ${component}`);
      const metadata={inode:Number(match[1]),type:match[2],bytes:Number(size[1]),raw};
      assert.ok(Number.isSafeInteger(metadata.inode)&&metadata.inode>0
        &&Number.isSafeInteger(metadata.bytes)&&metadata.bytes>=0,'Unsafe image stat integer');
      if(metadata.type==='symlink') {
        let stat=provenance.get(component);
        if(stat)assert.equal(stat.sha256,sha256(raw),'Symlink stat changed within collection');
        else {stat=retain(`${prefix}${sha256(component)}-stat.txt`,raw);provenance.set(component,stat);}
        result.unresolved.push({path:target,required:!optionalProperty,kind:'symlink',
          observedAt:component,scope:component===target?'selected-file':'ancestor',
          inode:metadata.inode,bytes:metadata.bytes,stat,linkTarget:null,linkTargetResolved:false,
          contentRead:false,selectionProven:false});
        assert.ok(optionalProperty,`Selected symlink/nonregular file unresolved: ${target} (symlink at ${component})`);
        return undefined;
      }
      if(component===target)return metadata;
      assert.equal(metadata.type,'directory',`Selected image ancestor is not a directory: ${component}`);
    }
  };
}
export function collectRole(roles,collector,options) {
  let partial;
  try {
    const result=collector({...options,onStart:role=>{assert.ok(!partial,'Role already registered');
      partial=role;roles.push(role);}});
    assert.equal(result,partial,'Collector did not return its registered role');
    result.collectionComplete=true;return result;
  } catch(error) {
    if(partial){partial.collectionComplete=false;partial.surfaceComplete=false;partial.collectionError=diagnostic(error);}
    throw error;
  }
}
function command(tool, args, maxBuffer) {
  assert.ok(Object.hasOwn(tools,tool));
  return execFileSync(tools[tool], args, {maxBuffer, timeout:LIMITS.commandTimeoutMs,
    killSignal:'SIGKILL', env:commandEnv, stdio:['ignore','pipe','pipe']});
}
export function decodeDebugfs({status = 0, stdout, stderr = Buffer.alloc(0)}, operation, target, limit) {
  safePath(target); assert.ok(['stat','ls','cat'].includes(operation));
  assert.ok(Buffer.isBuffer(stdout) && Buffer.isBuffer(stderr));
  assert.ok(stdout.length <= limit && stderr.length <= LIMITS.stderrBytes, 'debugfs response bound');
  const errors = stderr.toString().split(/\r?\n/).filter(line => line.trim()
    && !/^debugfs \d+(?:\.\d+)+(?:[-+A-Za-z0-9.]*)?(?: \([^\r\n]*\))?$/.test(line.trim()));
  const escaped = target.replace(/[.*+?^${}()|[\]\\]/g,'\\$&');
  const missing = new RegExp(`^(?:(?:debugfs|stat|${escaped}):\\s*)?File not found by ext2_lookup\\s*$`,'i');
  const body = stdout.toString().trim();
  if (operation === 'stat' && ((errors.length === 1 && missing.test(errors[0].trim()) && !body)
    || (!errors.length && missing.test(body)))) return null;
  assert.equal(status, 0, 'Read-only image tool failed');
  assert.equal(errors.length, 0, 'Unrecognized debugfs diagnostic');
  assert.ok(!/^\s*(?:debugfs|stat|ls|cat)\s*:/im.test(stdout.toString()), 'Unrecognized debugfs error');
  return stdout;
}
function imageAdapter(image) {
  return (operation,target,limit) => {
    safePath(target);
    const request = operation === 'ls' ? `ls -p ${target}` : `${operation} ${target}`;
    // debugfs reports some errors with exit status zero; inspect both streams.
    const result = spawnSyncRead(tools.debugfs, ['-R',request,image], limit);
    return decodeDebugfs(result, operation, target, limit);
  };
}
function spawnSyncRead(tool,args,limit) {
  // debugfs can fail with status zero, so stdout alone cannot authenticate a read.
  const result=syncSpawn(tool,args,{maxBuffer:Math.max(limit,LIMITS.stderrBytes),timeout:LIMITS.commandTimeoutMs,
    killSignal:'SIGKILL',env:commandEnv,stdio:['ignore','pipe','pipe']});
  if(result.error)throw result.error;
  const stdout=Buffer.isBuffer(result.stdout)?result.stdout:Buffer.from(result.stdout??'');
  const stderr=Buffer.isBuffer(result.stderr)?result.stderr:Buffer.from(result.stderr??'');
  assert.ok(stdout.length<=limit&&stderr.length<=LIMITS.stderrBytes,'debugfs response bound');
  return {status:result.status??-1,stdout,stderr};
}

export function textEvidence(bytes) {
  assert.ok(Buffer.isBuffer(bytes) && bytes.length <= LIMITS.textBytes, 'Framework text bound');
  const text = new TextDecoder('utf-8',{fatal:true}).decode(bytes);
  assert.ok(!text.includes('\0'), 'Framework text contains NUL');
  const matches = []; let totalMatches = 0;
  const lines = text.split(/\r?\n/);
  for (let index=0; index<lines.length; index++) {
    if (!/audio|mixer|soundtrigger|effect|ld\.config|linker|ro\.(?:vndk|treble|build)|vendor\.audio|namespace|factory|create/i.test(lines[index])) continue;
    totalMatches++;
    if (matches.length < LIMITS.textMatches) {
      const full = Buffer.from(lines[index]);
      matches.push({line:index+1,text:full.subarray(0,LIMITS.textLineBytes).toString(),bytes:full.length,
        sha256:sha256(full),truncated:full.length>LIMITS.textLineBytes});
    }
  }
  return {bytes:bytes.length,sha256:sha256(bytes),matches,totalMatches,capped:totalMatches>matches.length,
    parsed:false,selectionProven:false,xmlParsed:false,schemaValidated:false};
}
export function header(readelf) {
  const cls = readelf.match(/Class:\s+ELF(32|64)/)?.[1];
  const data = readelf.match(/Data:\s+([^\n]+)/)?.[1]?.trim();
  const machine = readelf.match(/Machine:\s+([^\n]+)/)?.[1]?.trim();
  if (!cls || !data || !machine) throw new Error('readelf ELF header is incomplete');
  return {class:`ELF${cls}`, data, machine};
}
export function versionEvidence(readelf) {
  const names = [...readelf.matchAll(/\bName:\s+([^\s\]\)]+)/g)].map(match => match[1])
    .filter((name,index,all) => all.indexOf(name) === index).slice(0,64);
  const lines = readelf.split('\n').filter(line => /Version (symbols|needs|definition|references)|\bName:\s+/i.test(line));
  return {sectionObserved:/Version (symbols|needs|definition|references)/i.test(readelf), nameCount:names.length,
    names, lines:lines.slice(0,48).map(line => line.slice(0,LIMITS.textLineBytes)), linesCapped:lines.length>48};
}
export function binaryHints(bytes) {
  const matches = []; let totalMatches=0, start=0;
  for (let index=0;index<=bytes.length;index++) {
    if (index<bytes.length && bytes[index]>=32 && bytes[index]<=126) continue;
    if (index-start>=4) {
      const full=bytes.subarray(start,index), text=full.toString('ascii');
      if (/audiohal|audio_policy|DevicesFactory|EffectsFactory|createPreferredImpl|dlopen|ro\.vndk|ld\.config|\/vendor\/etc\/|\/system\/etc\//i.test(text)) {
        totalMatches++;
        if(matches.length<LIMITS.stringMatches) matches.push({offset:start,bytes:full.length,sha256:sha256(full),
          text:text.slice(0,LIMITS.stringBytes),truncated:text.length>LIMITS.stringBytes});
      }
    }
    start=index+1;
  }
  return {matches,totalMatches,capped:totalMatches>matches.length,selectionProven:false};
}
export function parseElfEvidence(bytes, output, parseReadelf) {
  assert.ok(Buffer.isBuffer(bytes) && bytes.length>=20 && bytes.length<=LIMITS.elfBytes, 'Framework ELF byte bound');
  assert.equal(bytes.subarray(0,4).toString('hex'),'7f454c46'); assert.equal(bytes[5],1);
  assert.ok([1,2].includes(bytes[4]), 'Unknown ELF class');
  const wide=bytes[4]===2, machine=bytes.readUInt16LE(18);
  assert.equal(machine,wide?183:40,'ELF machine differs from ARM ABI');
  assert.ok(Buffer.isBuffer(output) && output.length<=LIMITS.readelfBytes);
  const text=output.toString(), parsed=parseReadelf(text),symbols=dynamicSymbols(text);
  assert.match(text, new RegExp(`Class:\\s+ELF${wide?64:32}\\b`));
  assert.match(text,/Data:\s+2's complement, little endian/);
  assert.match(text,wide?/Machine:\s+AArch64\b/:/Machine:\s+ARM\b/);
  assert.match(text,/Symbol table ['"]\.dynsym['"]/,'Missing dynamic symbol table');
  assert.ok(/Version (symbols|needs|definition) section|No version information found/i.test(text), 'Unrecognized version-table evidence');
  assert.ok(parsed.needed.length>0, 'Selected dynamic ELF has no observed DT_NEEDED');
  for (const needed of parsed.needed) assert.match(needed,/^[A-Za-z0-9_.+@-]+\.so(?:\.[0-9]+)*$/);
  const strong=symbols.filter(row=>row.undefined&&row.binding==='GLOBAL').map(row=>row.name);
  assert.deepEqual([...new Set(strong)].sort(),[...parsed.imports].sort(),'Parser-2 strong imports differ');
  const names=[...new Set([...text.matchAll(/\bName:\s+([^\s]+)/g)].map(match=>match[1]))];
  return {bytes:bytes.length,sha256:sha256(bytes),abi:wide?'ARM64':'ARM32',symbolParser:2,
    machine,soname:parsed.soname??null,needed:parsed.needed,
    strongImportCount:parsed.imports.length,weakImportCount:symbols.filter(row=>row.undefined&&row.binding==='WEAK').length,
    exportedSymbolCount:parsed.exports.length,dynamicSymbols:symbols,
    versionedImports:parsed.versionedImports.slice(0,128),versionedExports:parsed.versionedExports.slice(0,128),
    symbolsCapped:parsed.versionedImports.length>128||parsed.versionedExports.length>128,
    versionNames:names.slice(0,64),versionNamesCapped:names.length>64,
    factorySymbolHints:[...new Set([...parsed.imports,...parsed.exports].filter(name=>/audio|hal|factory|create|module|effect/i.test(name)))].slice(0,64),
    binaryHints:binaryHints(bytes),readelfBytes:output.length,readelfSha256:sha256(output),
    providerClosureValidated:false,selectionProven:false};
}

export function collectFrameworkSurface({read,inspect,retain,parseListing,parseReadelf,onStart=()=>{}}) {
  const result={role:'donor',device:DONOR.device,version:DONOR.version,elf:[],text:[],missing:[],unresolved:[],
    collectionComplete:false,surfaceComplete:false,optionalPropertiesResolved:false,
    coverage:{audioserver:false,libaudiohal32:false,libaudiohal64:false,init:false,linkerText:false,properties:false},
    readOperations:0,readBytes:0,selectionProven:false,namespaceValidated:false,providerClosureValidated:false};
  onStart(result);
  const readImage=(operation,target,limit)=>{
    safePath(target); assert.ok(++result.readOperations<=LIMITS.imageOperations,'Image operation bound');
    const bytes=read(operation,target,limit);
    if(bytes===null) {assert.equal(operation,'stat');return null;}
    assert.ok(Buffer.isBuffer(bytes)&&bytes.length<=limit,'Image adapter read bound');
    result.readBytes+=bytes.length; assert.ok(result.readBytes<=LIMITS.readBytes,'Aggregate image read bound');
    return bytes;
  };
  const stat=imagePathInspector(readImage,retain,result);
  const list=target=>{
    const metadata=stat(target);assert.equal(metadata?.type,'directory',`Required directory missing: ${target}`);
    const bytes=readImage('ls',target,LIMITS.listingBytes),rows=parseListing(bytes.toString());
    assert.equal(new Set(rows.map(row=>row.name)).size,rows.length,'Duplicate directory member');
    retain(`${sha256(target)}-listing.txt`,bytes);return rows;
  };
  const member=(target,limit,listing,optionalProperty=false)=>{
    const metadata=stat(target,optionalProperty);if(!metadata)return metadata;
    assert.equal(metadata.type,'regular',`Selected symlink/nonregular file unresolved: ${target}`);
    assert.ok(Number.isSafeInteger(metadata.bytes)&&metadata.bytes>0&&metadata.bytes<=limit,'Selected member size bound');
    if(listing){assert.equal(metadata.inode,listing.inode);assert.equal(metadata.bytes,listing.bytes);assert.equal(listing.mode&0xf000,0x8000);}
    const bytes=readImage('cat',target,limit+1);assert.equal(bytes.length,metadata.bytes,'Image member length differs');
    retain(`${sha256(target)}-stat.txt`,metadata.raw);return bytes;
  };
  const bin=list('/system/bin'),lib=list('/system/lib'),lib64=list('/system/lib64');
  const etc=list('/system/etc'),init=list('/system/etc/init');
  const server=bin.filter(row=>row.name==='audioserver');assert.equal(server.length,1,'Required audioserver absent');
  const selected=[{path:'/system/bin/audioserver',row:server[0],abi:null}];
  for(const [directory,rows,abi]of [['/system/lib',lib,'ARM32'],['/system/lib64',lib64,'ARM64']]) {
    const candidates=rows.filter(row=>/^libaudiohal(?:@[^/]+)?\.so$/.test(row.name)
      ||/^libaudiopolicy(?:managerdefault|service|engine.*)\.so$/.test(row.name));
    assert.ok(candidates.some(row=>row.name.startsWith('libaudiohal')),`libaudiohal family missing: ${directory}`);
    selected.push(...candidates.map(row=>({path:`${directory}/${row.name}`,row,abi})));
  }
  assert.ok(selected.length<=LIMITS.selectedElfFiles,'Selected ELF count bound');
  for(const item of selected) {
    const bytes=member(item.path,LIMITS.elfBytes,item.row);assert.ok(bytes,'Selected ELF missing');
    const raw=retain(`${sha256(item.path)}.elf`,bytes);
    const output=inspect(raw,bytes);const evidence=parseElfEvidence(bytes,output,parseReadelf);
    const symbols=retain(`${sha256(item.path)}-symbols.json`,JSON.stringify({symbolParser:2,elfSha256:evidence.sha256,
      abi:evidence.abi,needed:evidence.needed,symbols:evidence.dynamicSymbols}));delete evidence.dynamicSymbols;
    if(item.abi)assert.equal(evidence.abi,item.abi,'ELF directory ABI mismatch');
    const readelf=retain(`${sha256(item.path)}-readelf.txt`,output);
    result.elf.push({path:item.path,...evidence,raw,readelf,symbols});
  }
  const required=new Set(['/system/build.prop','/system/etc/init/audioserver.rc']);
  const textNames=new Map([
    ['/system/build.prop',null],['/system/etc/init/audioserver.rc',init.find(row=>row.name==='audioserver.rc')],
    ...OPTIONAL_PROPERTY_PATHS.filter(target=>target!=='/system/etc/prop.default').map(target=>[target,null]),
  ]);
  for(const row of etc)if(/^(?:ld\.config.*\.txt|linker\.config\.json|prop\.default)$/.test(row.name))textNames.set(`/system/etc/${row.name}`,row);
  for(const row of etc)if(/^audio_(?:policy|effects).*\.(?:xml|conf)$/.test(row.name))textNames.set(`/system/etc/${row.name}`,row);
  for(const row of init)if(/\.rc$/.test(row.name)&&/audio|media|sound/i.test(row.name))textNames.set(`/system/etc/init/${row.name}`,row);
  assert.ok(textNames.size<=LIMITS.selectedTextFiles,'Selected text count bound');
  for(const [target,listing]of textNames) {
    const bytes=member(target,LIMITS.textBytes,listing,OPTIONAL_PROPERTY_PATHS.includes(target));
    if(bytes===undefined)continue;
    if(!bytes){result.missing.push({path:target,required:required.has(target)});continue;}
    result.text.push({path:target,...textEvidence(bytes),raw:retain(`${sha256(target)}-text.txt`,bytes)});
  }
  result.coverage={audioserver:result.elf.some(row=>row.path==='/system/bin/audioserver'),
    libaudiohal32:result.elf.some(row=>row.path.startsWith('/system/lib/')&&row.abi==='ARM32'),
    libaudiohal64:result.elf.some(row=>row.path.startsWith('/system/lib64/')&&row.abi==='ARM64'),
    init:result.text.some(row=>row.path==='/system/etc/init/audioserver.rc'),
    linkerText:result.text.some(row=>/\/ld\.config.*\.txt$|\/linker\.config\.json$/.test(row.path)),
    properties:result.text.some(row=>row.path==='/system/build.prop')};
  result.surfaceComplete=Object.values(result.coverage).every(Boolean)&&!result.missing.some(row=>row.required);
  result.collectionComplete=true;
  return result;
}

export function collectVendorContractTargets({read,inspect,retain,parseReadelf,contract,onStart=()=>{}}) {
  const result={role:'base',device:BASE_VENDOR.device,version:BASE_VENDOR.version,
    vendorSha256:BASE_VENDOR.vendorSha256,elf:[],text:[],missing:[],includeHints:[],unresolved:[],
    collectionComplete:false,readOperations:0,readBytes:0,
    xmlParsed:false,includeGraphValidated:false,policyRootSelected:false,providerClosureValidated:false};
  onStart(result);
  const fetch=(operation,target,limit)=>{
    safePath(target);assert.ok(++result.readOperations<=LIMITS.imageOperations,'Vendor operation bound');
    const bytes=read(operation,target,limit);
    if(bytes===null){assert.equal(operation,'stat');return null;}
    assert.ok(Buffer.isBuffer(bytes)&&bytes.length<=limit,'Vendor read bound');
    result.readBytes+=bytes.length;assert.ok(result.readBytes<=LIMITS.readBytes,'Vendor aggregate read bound');return bytes;
  };
  const stat=imagePathInspector(fetch,retain,result,'base-');
  const member=(logical,limit)=>{
    assert.ok(logical.startsWith('/vendor/'));const target=logical.slice('/vendor'.length);
    const metadata=stat(target);if(metadata===null)return null;
    assert.equal(metadata.type,'regular','Selected vendor target must be regular');
    const size=metadata.bytes;
    assert.ok(Number.isSafeInteger(size)&&size>0&&size<=limit,'Vendor member size bound');
    const bytes=fetch('cat',target,limit+1);assert.equal(bytes.length,size,'Vendor member length differs');
    retain(`base-${sha256(logical)}-stat.txt`,metadata.raw);return bytes;
  };
  assert.ok(contract.services.length>0,'Audio service evidence missing');
  const serviceAbis=new Set(contract.services.map(row=>row.abi));
  const selected=[...contract.services,...contract.implementations.filter(row=>serviceAbis.has(row.abi))];
  assert.ok(selected.length<=LIMITS.selectedElfFiles,'Vendor selected ELF count bound');
  for(const item of selected) {
    const bytes=member(item.path,LIMITS.elfBytes);assert.ok(bytes,'Pinned vendor ELF missing');
    assert.equal(sha256(bytes),item.sha256,'Vendor ELF differs from accepted run');
    const raw=retain(`base-${sha256(item.path)}.elf`,bytes),output=inspect(raw,bytes);
    const evidence=parseElfEvidence(bytes,output,parseReadelf);assert.equal(evidence.abi,item.abi,'Vendor ABI differs');
    assert.deepEqual(evidence.needed,item.needed,'Vendor dependencies differ from accepted run');
    const symbols=retain(`base-${sha256(item.path)}-symbols.json`,JSON.stringify({symbolParser:2,
      elfSha256:evidence.sha256,abi:evidence.abi,needed:evidence.needed,symbols:evidence.dynamicSymbols}));
    delete evidence.dynamicSymbols;
    const readelf=retain(`base-${sha256(item.path)}-readelf.txt`,output);
    result.elf.push({path:item.path,...evidence,raw,readelf,symbols});
  }
  // This follows literal XInclude hints solely to retain raw targets. Comments,
  // namespaces, include semantics, policy precedence and Q schema remain unproved.
  const queue=contract.policyRoots.map(row=>({path:row.path,sha256:row.sha256})),seen=new Set();
  for(let cursor=0;cursor<queue.length;cursor++) {
    const item=queue[cursor];if(seen.has(item.path))continue;seen.add(item.path);
    assert.ok(seen.size<=LIMITS.selectedTextFiles,'Vendor text count bound');
    const bytes=member(item.path,LIMITS.textBytes);
    if(bytes===null){result.missing.push({path:item.path,reason:'literal include/root target missing'});continue;}
    if(item.sha256)assert.equal(sha256(bytes),item.sha256,'Policy root differs from accepted run');
    const evidence=textEvidence(bytes),text=new TextDecoder('utf-8',{fatal:true}).decode(bytes);
    assert.ok(!/<!DOCTYPE|<!ENTITY/i.test(text),'Unsupported policy entity declaration');
    result.text.push({path:item.path,...evidence,raw:retain(`base-${sha256(item.path)}-text.txt`,bytes)});
    const hints=[...text.matchAll(/<xi:include\b[^>]*\bhref=["']([^"']+)["']/g)];
    assert.ok(hints.length<=64,'Per-file include hint bound');
    for(const match of hints){const hint=includeHint(item.path,match[1]);assert.ok(hint.target,hint.reason);
      result.includeHints.push({source:item.path,...hint,xmlParsed:false});
      assert.ok(result.includeHints.length<=128,'Aggregate include hint bound');queue.push({path:hint.target});}
  }
  result.collectionComplete=true;return result;
}

export function validatePlan(plan) {
  assert.ok(Number.isSafeInteger(plan.imageBytes)&&plan.imageBytes>0&&plan.imageBytes<=LIMITS.imageBytes,'Derived image bound');
  assert.ok(Number.isSafeInteger(plan.dataBytes)&&plan.dataBytes>0&&plan.dataBytes<=LIMITS.imageBytes,'OTA decompression bound');
  assert.ok(Array.isArray(plan.operations)&&plan.operations.length<=LIMITS.transferOperations,'OTA operation bound');
  for(const op of plan.operations)assert.ok(['new','zero','erase'].includes(op.kind)&&Number.isSafeInteger(op.start)
    &&Number.isSafeInteger(op.end)&&op.start>=0&&op.end>op.start&&op.end<=plan.imageBytes
    &&op.start%4096===0&&op.end%4096===0,'Invalid bounded OTA byte range');
  const writes=plan.operations.reduce((sum,op)=>sum+op.end-op.start,0);
  assert.ok(Number.isSafeInteger(writes)&&writes<=LIMITS.transferWriteBytes,'OTA write bound');
  return plan;
}
export async function reconstructFromChild(child, plan, destination, reconstruct, {timeoutMs=LIMITS.extractTimeoutMs,reapMs=LIMITS.childReapMs}={}) {
  validatePlan(plan);let stderrBytes=0,compressedBytes=0,plainBytes=0,closed=false;
  const controller=new AbortController();
  const closedPromise=new Promise((resolve,reject)=>{
    child.once('error',error=>{controller.abort(error);reject(error);});
    child.once('close',(code,signal)=>{closed=true;code===0?resolve():reject(new Error(`Cached ZIP reader failed: ${code??signal}`));});
  });
  // Attach handlers immediately: malformed compressed data or a dead child may fail first.
  const compressed=new Transform({transform(chunk,encoding,done){compressedBytes+=chunk.length;
    done(compressedBytes<=LIMITS.archiveBytes?null:new Error('Compressed source bound'),chunk);}});
  const plain=new Transform({transform(chunk,encoding,done){plainBytes+=chunk.length;
    done(plainBytes<=plan.dataBytes?null:new Error('Decompressed source exceeds OTA plan'),chunk);}});
  const abort=error=>{if(!controller.signal.aborted)controller.abort(error);if(!closed)child.kill('SIGKILL');};
  child.stderr.on('data',chunk=>{stderrBytes+=chunk.length;if(stderrBytes>LIMITS.stderrBytes)abort(new Error('ZIP reader stderr bound'));});
  const timeout=setTimeout(()=>abort(new Error('OTA extraction deadline exceeded')),timeoutMs);
  const decode=pipeline(child.stdout,compressed,createBrotliDecompress(),plain,{signal:controller.signal});
  const reconstructing=reconstruct(plan,plain,destination);
  const work=Promise.all([decode,reconstructing,closedPromise]);
  try {await work;assert.equal(plainBytes,plan.dataBytes,'OTA length mismatch');}
  catch(error){abort(error);throw error;}
  finally {
    clearTimeout(timeout);if(!closed)child.kill('SIGKILL');
    let reapTimer;
    try {
      await Promise.race([Promise.allSettled([decode,reconstructing,closedPromise]),new Promise((resolve,reject)=>{
        reapTimer=setTimeout(()=>reject(new Error('ZIP reader did not reap after SIGKILL')),reapMs);
      })]);
    } finally {clearTimeout(reapTimer);}
  }
  return {compressedBytes,plainBytes,stderrBytes};
}
export function evidenceWriter(root) {
  const identity=fs.lstatSync(root);assert.ok(identity.isDirectory()&&!identity.isSymbolicLink());
  let bytes=0,count=0;
  return (name,input)=>{
    const current=fs.lstatSync(root);assert.equal(current.dev,identity.dev);assert.equal(current.ino,identity.ino);
    assert.ok(current.isDirectory()&&!current.isSymbolicLink());assert.match(name,/^[A-Za-z0-9_.-]+$/);
    const buffer=Buffer.from(input);bytes+=buffer.length;count++;
    assert.ok(bytes<=LIMITS.evidenceBytes&&count<=LIMITS.evidenceFiles,'Evidence retention bound');
    const filename=path.join(root,name);fs.writeFileSync(filename,buffer,{flag:'wx',mode:0o600});
    assert.ok(fs.readFileSync(filename).equals(buffer),'Evidence readback differs');
    return {file:name,bytes:buffer.length,sha256:sha256(buffer)};
  };
}
export function commitReport(stage, destination, report, {io=fs}={}) {
  assert.ok(!io.existsSync(destination),'Output transaction target exists');
  const identity=io.lstatSync(stage);assert.ok(identity.isDirectory()&&!identity.isSymbolicLink());
  const check=()=>{const now=io.lstatSync(stage);assert.ok(now.isDirectory()&&!now.isSymbolicLink());assert.equal(now.dev,identity.dev);assert.equal(now.ino,identity.ino);};
  const write=(name,bytes,limit)=>{check();assert.ok(bytes.length<=limit,'Report output bound');
    io.writeFileSync(path.join(stage,name),bytes,{flag:'wx',mode:0o600});return{file:name,bytes:bytes.length,sha256:sha256(bytes)};};
  const elfCount=report.roles.reduce((sum,role)=>sum+role.elf.length,0),textCount=report.roles.reduce((sum,role)=>sum+role.text.length,0);
  const unresolved=report.roles.reduce((sum,role)=>sum+(role.unresolved?.length??0),0);
  const summary=Buffer.from(`Audio contract audit: ${report.status}\nFramework/vendor ELF: ${elfCount}; text files: ${textCount}; unresolved symlink observations: ${unresolved}; interface dependency rows: ${report.interfaceContract?.rows.length??0}; errors: ${report.errors.length}; omissions: ${report.omissions.length}.\nStatic observations only. All compatibility, selection, closure, runtime, hardware and readiness gates remain false.\n`);
  const outputs=[write('audio-contract-audit.json',Buffer.from(JSON.stringify(report,null,2)+'\n'),LIMITS.outputBytes),
    write('summary.md',summary,LIMITS.summaryBytes)];
  const completion={schema:1,status:report.status,outputs:outputs.map(row=>({...row})),compatibilityValidated:false};
  outputs.push(write('completion.json',Buffer.from(JSON.stringify(completion)+'\n'),LIMITS.summaryBytes));
  for(const row of outputs){check();const filename=path.join(stage,row.file),stat=io.lstatSync(filename);
    assert.ok(stat.isFile()&&!stat.isSymbolicLink()&&stat.nlink===1);assert.equal(stat.size,row.bytes);
    assert.equal(sha256(io.readFileSync(filename)),row.sha256,'Output transaction readback differs');}
  check();io.renameSync(stage,destination);
  for(const row of outputs)assert.equal(sha256(io.readFileSync(path.join(destination,row.file))),row.sha256,'Published output readback differs');
  return outputs;
}
export async function rehashInputs(ledger,report) {
  for(const before of ledger){try{const after=await captureInput(before.path,null,before.limit);
    const unchanged=before.bytes===after.bytes&&before.sha256===after.sha256;
    report.inputIntegrity.push({...before,unchanged});if(!unchanged)report.errors.push(`Input drift: ${before.path}`);
  }catch(error){report.inputIntegrity.push({...before,unchanged:false,error:diagnostic(error)});report.errors.push(`Input recheck failed: ${before.path}`);}}
}

export async function collectStatic() {
  hostedBoundary();const ledger=[];
  const self=await verifyCollectorSelf(fileURLToPath(import.meta.url),process.env.AUDIO_CONTRACT_AUDIT_SCRIPT_SHA256,ledger);
  const source=await verifyPinnedSource(project,ledger),helpers=await loadHelpers();
  const vendor=await verifyVendorReport(path.join(project,vendorRelative),ledger);
  for(const name of ['.github/workflows/audio-contract-audit.yml','tests/audio-contract-audit.test.mjs','docs/audio-contract-audit.md'])
    await captureInput(path.join(project,name),null,512*1024,ledger);
  const archive=path.join(project,'.rom-cache/roms',`${DONOR.md5}.zip`);
  const temp=fs.mkdtempSync(path.join(hostedTemp,'audio-contract-work-'));
  const stage=path.join(temp,'outputs'),work=path.join(temp,'work');
  fs.mkdirSync(stage,{mode:0o700});fs.mkdirSync(work,{mode:0o700});
  const evidence=path.join(stage,'evidence');fs.mkdirSync(evidence,{mode:0o700});
  const retain=evidenceWriter(evidence);
  const report={schema:1,run:process.env.GITHUB_RUN_ID,commit:process.env.GITHUB_SHA,
    status:'collecting',scope:'pinned-donor-framework-vs-vayu-audio-static-contract-candidates',
    baseline:BASELINE,collector:self,sourcePins:source,vendorReport:vendor,
    roles:[],inputIntegrity:[],errors:[],omissions:[],gates:{...CLOSED_GATES},historicalNeverallow:[5350,16,8],
    factorySelectionProven:false,configSelectionProven:false,namespaceValidated:false,providerClosureValidated:false,
    xmlParsed:false,schemaValidated:false,
    limitations:['Stock donor framework and stock vayu vendor inputs; candidate namespaces and properties are not resolved.',
      'DT_NEEDED and full dynsym/version tables, including weak imports, are retained; providers and transitive closure are not resolved.',
      'Compiled interface candidates and literal include targets do not prove factory registration, effective policy selection or Q schema.',
      'Optional property symlinks or linked ancestors are stat-only unresolved observations; no link target or effective property selection is established.',
      'No Android ELF, service, linker, init, Binder/HIDL call, audio driver, XML/schema validator or hardware executes.']};
  try {
    try {
      report.archive=await captureInput(archive,{sha256:DONOR.archiveSha256,md5:DONOR.md5},LIMITS.archiveBytes,ledger);
      const transfer=command('unzip',['-p',archive,'system.transfer.list'],LIMITS.transferBytes);
      retain('system.transfer.list',transfer);
      const plan=validatePlan(helpers.planFullOta(transfer.toString()));
      report.transfer={imageBytes:plan.imageBytes,dataBytes:plan.dataBytes,operations:plan.operations.length,sha256:sha256(transfer)};
      const disk=fs.statfsSync(work);assert.ok(disk.bavail*disk.bsize>=plan.imageBytes+512*1024**2,'Insufficient runner image space');
      const image=path.join(work,'donor-system.img');
      const child=spawn(tools.unzip,['-p',archive,'system.new.dat.br'],{env:commandEnv,stdio:['ignore','pipe','pipe']});
      report.extraction=await reconstructFromChild(child,plan,image,helpers.reconstructStream);
      const derived=await captureInput(image,{sha256:DONOR.systemSha256,bytes:plan.imageBytes},LIMITS.imageBytes,ledger);
      report.systemImage={...derived,provenance:'pinned donor ZIP reconstructed by pinned full-OTA helper'};
      const role=collectRole(report.roles,collectFrameworkSurface,{read:imageAdapter(image),...helpers,retain,
        inspect:(raw)=>command('readelf',['--wide','--file-header','--dynamic','--dyn-syms','--version-info',path.join(evidence,raw.file)],LIMITS.readelfBytes)});
      for(const[key,seen]of Object.entries(role.coverage))if(!seen)report.omissions.push({reason:`required observation missing: ${key}`});
      for(const missing of role.missing)if(missing.required)report.omissions.push({...missing,reason:'required framework text missing'});
      const extractor=sha256(Buffer.concat([fs.readFileSync(path.join(project,'scripts/audit.mjs')),
        fs.readFileSync(path.join(project,'scripts/cache.mjs'))]));
      const cache=path.join(project,'.rom-cache/vendor',BASE_VENDOR.md5,extractor);
      await captureInput(path.join(cache,'ready.json'),null,16384,ledger);
      const ready=JSON.parse(fs.readFileSync(path.join(cache,'ready.json')));
      assert.ok(ready.schema===1&&ready.md5===BASE_VENDOR.md5&&ready.extractor===extractor
        &&ready.sha256===BASE_VENDOR.vendorSha256,'Fixed vayu vendor cache metadata differs');
      await captureInput(path.join(cache,'metadata/source.json'),null,16384,ledger);
      const provenance=JSON.parse(fs.readFileSync(path.join(cache,'metadata/source.json')));
      for(const [key,value] of Object.entries({role:'base',device:BASE_VENDOR.device,android:'11',version:BASE_VENDOR.version,
        md5:BASE_VENDOR.md5,sha256:BASE_VENDOR.archiveSha256}))assert.equal(provenance[key],value,'Vayu source pin differs');
      const vendorImage=path.join(cache,'vendor.img');
      report.vendorImage=await captureInput(vendorImage,{sha256:BASE_VENDOR.vendorSha256},4*1024**3,ledger);
      const targets=collectRole(report.roles,collectVendorContractTargets,{read:imageAdapter(vendorImage),retain,parseReadelf:helpers.parseReadelf,
        contract:vendor.contract,inspect:raw=>command('readelf',['--wide','--file-header','--dynamic','--dyn-syms','--version-info',
          path.join(evidence,raw.file)],LIMITS.readelfBytes)});
      report.interfaceContract=compareFrameworkContracts(role,targets);
      if(!report.interfaceContract.frameworkInterfaceDependencyObserved)report.omissions.push({reason:'No direct donor audio HIDL dependency observed; dlopen/loader implementation must be inspected'});
      for(const row of report.interfaceContract.rows)if(!row.serviceCandidates.some(service=>service.implementations.length))
        report.omissions.push({client:row.client.path,dependency:row.dependency,reason:'No matching compiled implementation observed in service ABI'});
      report.omissions.push(...targets.missing);
      report.status=report.omissions.length?'blocked-audio-contract-observations-incomplete':'audio-contract-candidates-collected-runtime-unproved';
    } catch(error){report.errors.push(diagnostic(error));report.status='blocked-audio-contract-collection';}
    await rehashInputs(ledger,report);
    // Cleanup failure is part of collection failure and occurs before report publication.
    try{fs.rmSync(work,{recursive:true});}catch(error){report.errors.push(`Private runner work cleanup failed: ${diagnostic(error)}`);}
    if(report.errors.length)report.status='blocked-audio-contract-collection';
    const out=path.join(hostedTemp,`audio-contract-audit-${process.env.GITHUB_RUN_ID}`);
    assert.ok(process.env.GITHUB_OUTPUT,'Workflow output channel missing');
    const outputs=commitReport(stage,out,report);
    fs.rmSync(temp,{recursive:true});
    fs.appendFileSync(process.env.GITHUB_OUTPUT,'pair_verified=true\n');
    console.log(`Audio contract audit: ${report.status}; report files: ${outputs.length}.`);
    if(report.errors.length||report.omissions.length)process.exitCode=1;
    return {out,status:report.status};
  } finally {fs.rmSync(temp,{recursive:true,force:true});}
}
export async function main(mode=process.argv[2]??'collect') {
  hostedBoundary();await verifyCollectorSelf();await verifyPinnedSource();
  if(mode==='verify-source'){await loadHelpers();console.log('Verified collector and complete pinned baseline helper closure.');return;}
  if(mode==='cache-keys'){
    assert.ok(process.env.GITHUB_OUTPUT);const extractor=sha256(Buffer.concat([fs.readFileSync(path.join(project,'scripts/audit.mjs')),
      fs.readFileSync(path.join(project,'scripts/cache.mjs'))]));
    fs.appendFileSync(process.env.GITHUB_OUTPUT,`extractor=${extractor}\n`);return;
  }
  if(mode==='authenticate'){await verifyVendorReport(path.join(project,vendorRelative));console.log('Verified pinned small vendor report.');return;}
  assert.equal(mode,'collect','Unknown audio contract collector mode');return collectStatic();
}
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url))
  main().catch(error=>{console.error(diagnostic(error));process.exitCode=1;});
