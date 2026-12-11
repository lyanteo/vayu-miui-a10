import * as fs from 'node:fs';
import * as path from 'node:path';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { gzipSync } from 'node:zlib';
import { debugfsReadRequest, requireHostedPolicyRunner } from './policy-service-audit.mjs';

const sha256 = value => createHash('sha256').update(value).digest('hex');
const typeBits = new Map([['directory', 0x4000], ['regular', 0x8000], ['symlink', 0xa000],
  ['character special', 0x2000], ['block special', 0x6000], ['FIFO', 0x1000], ['socket', 0xc000]]);
const attributes = ['security.selinux', 'security.capability'];

export function serviceFileTargets(role, partition, physicalRoot) {
  const partitions = role === 'donor' ? ['system', 'vendor'] : role === 'base' ? ['system', 'system_ext', 'product', 'vendor'] : [];
  if (!partitions.includes(partition) || !['', ...(partition === 'system' ? ['/system'] : [])].includes(physicalRoot)) {
    throw new Error('File evidence requires a selected policy-domain source partition/root');
  }
  return ['vpsservice', 'perfservice', 'install-recovery.sh'].map(name => ({
    role, partition, logicalPath: `/${partition}/bin/${name}`, imagePath: `${physicalRoot}/bin/${name}`,
  }));
}

function completedRead(probe) {
  if (probe.error || probe.signal || probe.status !== 0) throw new Error('Image reader did not complete normally');
  // debugfs may return exit zero for lookup/I/O failures. No such diagnostic
  // authorizes an absence observation; only a complete parent listing does.
  const diagnostic = String(probe.stderr ?? '').split('\n').filter(line => line.trim()
    && !/^debugfs \d+\.\d+(?:\.\d+)?(?:[-+~.A-Za-z0-9]*)? \([^\r\n]+\)$/.test(line));
  if (diagnostic.length) throw new Error(`Image reader diagnostic: ${JSON.stringify(diagnostic.join('\n').slice(0, 512))}`);
  return String(probe.stdout ?? '');
}

export function completeDirectoryListing(probe) {
  const text = completedRead(probe), lines = text.split('\n').filter(line => line.trim());
  if (!lines.length || lines.some(line => !/^\/\d+\/[0-7]+\/\d+\/\d+\/[^/\x00-\x1f\x7f]{0,255}\/(?:\d+)?\/$/.test(line))) {
    throw new Error('Incomplete or unrecognized directory listing');
  }
  const dots = lines.map(line => line.split('/')).filter(fields => ['.', '..'].includes(fields[5]));
  if (dots.length !== 2 || new Set(dots.map(fields => fields[5])).size !== 2
    || dots.some(fields => Number(fields[1]) < 1 || (Number.parseInt(fields[2], 8) & 0xf000) !== 0x4000)) {
    throw new Error('Directory listing lacks its two live directory entries');
  }
  // Unrelated basenames (for example toybox's '[') remain data. Only the
  // prevalidated target components ever enter a debugfs request.
  const entries = lines.map(line => line.split('/')).filter(fields => !['.', '..'].includes(fields[5]) && Number(fields[1]) !== 0)
    .map(fields => { const mode = Number.parseInt(fields[2], 8); return { name: fields[5], inode: Number(fields[1]), mode,
      uid: Number(fields[3]), gid: Number(fields[4]), size: fields[6] ? Number(fields[6]) : null, type: mode & 0xf000 }; });
  if (new Set(entries.map(entry => entry.name)).size !== entries.length
    || entries.some(entry => ![entry.inode, entry.mode, entry.uid, entry.gid, entry.size ?? 0].every(Number.isSafeInteger))) {
    throw new Error('Ambiguous directory entry identity');
  }
  return { inode: Number(dots.find(fields => fields[5] === '.')[1]), entries };
}

export function inodeForListedEntry(probe, entry) {
  const text = completedRead(probe);
  const heads = [...text.matchAll(/^Inode:\s+(\d+)\s+Type:\s+(.+?)\s+Mode:\s+([0-7]+)\b/gm)];
  const owners = [...text.matchAll(/^User:\s+(\d+)\s+Group:\s+(\d+)\s+.*?Size:\s+(\d+)\b/gm)];
  if (heads.length !== 1 || owners.length !== 1) throw new Error('Unrecognized inode identity');
  const [, inode, type, mode] = heads[0], [, uid, gid, size] = owners[0];
  if (!typeBits.has(type) || Number(inode) !== entry.inode || typeBits.get(type) !== entry.type
    || Number.parseInt(mode, 8) !== (entry.mode & 0xfff) || Number(uid) !== entry.uid || Number(gid) !== entry.gid
    || !Number.isSafeInteger(Number(size)) || (entry.size !== null && Number(size) !== entry.size)) {
    throw new Error('Directory entry and inode metadata differ');
  }
  const listedAttributes = attributes.flatMap(name => {
    const matches = [...text.matchAll(new RegExp(`^  ${name.replace('.', '\\.')} \\((\\d+)\\)(?: =.*)?$`, 'gm'))];
    if (matches.length > 1 || (matches.length && Number(matches[0][1]) > 512)) throw new Error('Unrecognized security xattr metadata');
    return matches.length ? [{ name, bytes: Number(matches[0][1]) }] : [];
  });
  return { inode: Number(inode), type, mode: Number.parseInt(mode, 8), uid: Number(uid), gid: Number(gid), size: Number(size),
    sourceInodeSha256: sha256(text), listedAttributes,
    fastLinkTargetText: type === 'symlink' ? text.match(/^Fast link dest: (.*)$/m)?.[1] ?? null : null };
}

// The traversal accepts only transcripts through a caller-supplied reader.
// Actual image/tool access exists exclusively in the hosted wrapper below.
export function traceServiceFile(target, read) {
  debugfsReadRequest('stat', target.imagePath); // Validate before invoking any reader.
  const components = target.imagePath.slice(1).split('/');
  const trace = [];
  let directory = '/', expectedDirectoryInode;
  const result = { ...target, trace, finalEntryExamined: false, followedImageSymlink: false,
    serviceImplementationIdentified: false, fileContextSelectionProven: false, initTransitionProven: false,
    serviceRegistrationProven: false, capabilityNeedProven: false, runtimeValidated: false };
  for (const [index, name] of components.entries()) {
    const listing = completeDirectoryListing(read('list', directory));
    if (expectedDirectoryInode !== undefined && listing.inode !== expectedDirectoryInode) throw new Error('Traversal directory inode differs');
    const entry = listing.entries.find(item => item.name === name);
    const member = directory === '/' ? `/${name}` : `${directory}/${name}`;
    const last = index === components.length - 1;
    trace.push({ directory, directoryInode: listing.inode, name, entry: entry ?? null });
    if (!entry) return { ...result, status: last ? 'final-entry-absent' : 'ancestor-entry-absent', missingImagePath: member,
      finalEntryExamined: last, absenceDoesNotProveServiceUnused: true };
    if (!last) {
      if (entry.type !== 0x4000) return { ...result, status: entry.type === 0xa000 ? 'ancestor-is-symlink' : 'ancestor-is-not-directory', blockedImagePath: member };
      directory = member; expectedDirectoryInode = entry.inode; continue;
    }
    const inode = inodeForListedEntry(read('stat', member), entry), security = [];
    for (const attribute of inode.type === 'regular' ? inode.listedAttributes : []) {
      const probe = read('xattr', member, attribute.name);
      completedRead(probe);
      if (!Buffer.isBuffer(probe.bytes) || probe.bytes.length !== attribute.bytes) throw new Error('Security xattr read differs from inode metadata');
      const label = attribute.name === 'security.selinux' ? probe.bytes.toString('utf8').replace(/\0$/, '') : null;
      if (label !== null && !/^u:object_r:[A-Za-z0-9_]+:s0(?:[:A-Za-z0-9_,.-]*)?$/.test(label)) throw new Error('Unexpected security.selinux bytes');
      security.push({ ...attribute, hex: probe.bytes.toString('hex'), ...(label !== null && { label }) });
    }
    return { ...result, status: inode.type === 'regular' ? 'regular-file' : inode.type === 'symlink' ? 'final-is-symlink' : 'final-is-special-file',
      finalEntryExamined: true, inode, security, securityAttributesNotRead: attributes.filter(name => !security.some(item => item.name === name)),
      unlistedSecurityAttributeAbsenceProven: false, symlinkTargetResolved: false };
  }
  throw new Error('Empty service image path');
}

export function collectServiceFileEvidence({ image, role, partition, physicalRoot, source, work, evidence }) {
  requireHostedPolicyRunner();
  if (process.env.GITHUB_REPOSITORY !== 'lyanteo/vayu-miui-a10' || !/^\d+$/.test(process.env.GITHUB_RUN_ID ?? '') || process.arch !== 'x64') {
    throw new Error('File evidence requires the selected repository and numeric run on an x64 hosted runner');
  }
  const targets = serviceFileTargets(role, partition, physicalRoot);
  if (source?.auditRun !== '48029499436' || source.auditReportSha256 !== '6d6788e37bf5165245ee6b707f96e8492b0cdae9054651b0fa888ca7a9c6a938'
    || source.rom?.role !== role || !/^[0-9a-f]{32}$/.test(source.rom.md5 ?? '')
    || ![source.zipSha256, source.vendorSha256].every(value => /^[0-9a-f]{64}$/.test(value ?? ''))) {
    throw new Error('File evidence lacks its verified fixed-ROM source receipt');
  }
  const imageStat = fs.lstatSync(image);
  if (!imageStat.isFile() || imageStat.isSymbolicLink()) throw new Error('File evidence image must be an ordinary runner file');
  for (const directory of [work, evidence]) {
    const stat = fs.lstatSync(directory);
    if (!stat.isDirectory() || stat.isSymbolicLink()) throw new Error('File evidence output must be an existing regular directory');
  }
  const probes = [], observations = [], cache = new Map();
  const evidenceName = `service-file-${role}-${partition}.json.gz`;
  const destination = path.join(evidence, evidenceName);
  if (fs.existsSync(destination)) throw new Error('Service file evidence already exists');
  let failure;
  const read = (operation, member, attribute) => {
    const key = JSON.stringify([operation, member, attribute]);
    if (cache.has(key)) return cache.get(key);
    const output = path.join(work, `service-file-${role}-${partition}-${probes.length}.xattr`);
    if (fs.existsSync(output)) throw new Error('Fresh xattr output already exists');
    const request = debugfsReadRequest(operation, member, { work, output, attribute });
    const processResult = spawnSync('debugfs', ['-R', request, image], { encoding: 'utf8', maxBuffer: 2 * 1024 * 1024,
      timeout: 60000, stdio: ['ignore', 'pipe', 'pipe'] });
    const probe = { operation, member, ...(attribute && { attribute }), request, status: processResult.status,
      signal: processResult.signal, stdout: processResult.stdout ?? '', stderr: processResult.stderr ?? '',
      ...(processResult.error && { error: { code: processResult.error.code, message: String(processResult.error.message).slice(0, 512) } }) };
    probes.push(probe); // Keep diagnostics even if validation or the next read fails.
    if (operation === 'xattr') {
      completedRead(probe);
      const stat = fs.lstatSync(output, { throwIfNoEntry: false });
      if (!stat?.isFile() || stat.isSymbolicLink() || stat.size > 512) throw new Error('Security xattr output is absent, special or oversized');
      probe.bytes = fs.readFileSync(output);
    }
    cache.set(key, probe); return probe;
  };
  try {
    for (const target of targets) observations.push(traceServiceFile(target, read));
  } catch (error) { failure = error; }
  const payload = JSON.stringify({ schema: 1, run: process.env.GITHUB_RUN_ID, role, partition, physicalRoot, source,
    complete: !failure, observations, probes: probes.map(({ bytes, ...probe }) => ({ ...probe, ...(bytes && { bytesHex: bytes.toString('hex') }) })),
    ...(failure && { error: { message: String(failure.message).slice(0, 4096) } }),
    historicalNeverallow: { statements: 5350, failedChecks: 16, conflictingAllows: 8, resolved: false },
    imageModified: false, romCodeExecuted: false, readyToPackage: false, readyToFlash: false, deviceBootTested: false });
  const compressed = gzipSync(payload);
  fs.writeFileSync(destination, compressed, { flag: 'wx' });
  if (failure) throw failure;
  return { role, partition, physicalRoot, source, complete: true, observations, evidence: evidenceName,
    evidenceBytes: compressed.length, evidenceSha256: sha256(compressed),
    scope: 'Exact directory entries, inode metadata and positively listed security xattrs; no symlink traversal, executable bytes or effective startup evaluation' };
}
