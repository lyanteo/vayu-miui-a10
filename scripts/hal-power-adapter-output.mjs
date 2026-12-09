import fs from 'node:fs';
import path from 'node:path';
import { createHash, randomBytes } from 'node:crypto';

export const reportNames = Object.freeze(['hal-power-adapter.json', 'summary.md']);
export const confirmationName = 'output-confirmation.json';
const failureName = 'output-failure.json';
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const identity = stat => ({ dev: stat.dev, ino: stat.ino });
const sameIdentity = (a, b) => a?.dev === b?.dev && a?.ino === b?.ino;
const diagnostic = error => String(error?.message ?? error).slice(0, 1024);
const leafLimit = member => member.endsWith(reportNames[0]) ? 4 * 1024 * 1024 : 65536;
const ordinary = stat => stat.isFile() && stat.nlink === 1;

function rootIdentity(directory) {
  if (!path.isAbsolute(directory) || path.resolve(directory) !== directory
      || fs.realpathSync(directory) !== directory || !fs.lstatSync(directory).isDirectory()) throw new Error('Power output directory must be canonical and ordinary');
  return identity(fs.lstatSync(directory));
}
function checkRoot(directory, expected) {
  if (!sameIdentity(rootIdentity(directory), expected)) throw new Error('Power output directory identity changed');
}
function existingLeaf(directory, member, root) {
  checkRoot(directory, root);
  const filename = path.join(directory, member);
  try {
    const stat = fs.lstatSync(filename);
    if (!ordinary(stat) || fs.realpathSync(filename) !== filename) throw new Error(`Power output leaf alias rejected: ${member}`);
    return { filename, stat, ...identity(stat) };
  } catch (error) { if (error.code === 'ENOENT') return null; throw error; }
}
function readDescriptor(fd, size) {
  const bytes = Buffer.alloc(size);
  let offset = 0;
  while (offset < size) {
    const count = fs.readSync(fd, bytes, offset, size - offset, offset);
    if (count === 0) throw new Error('Power output descriptor ended before its captured size');
    offset += count;
  }
  return bytes;
}
function readLeaf(directory, member, root, { retainDescriptor = false } = {}) {
  const leaf = existingLeaf(directory, member, root);
  if (!leaf || leaf.stat.size > leafLimit(member)) throw new Error(`Missing or oversized Power output: ${member}`);
  const fd = fs.openSync(leaf.filename, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
  let retained = false;
  try {
    const stat = fs.fstatSync(fd);
    if (!ordinary(stat) || !sameIdentity(stat, leaf) || stat.size > leafLimit(member)) throw new Error(`Power output changed during read: ${member}`);
    const bytes = fs.readFileSync(fd);
    const after = existingLeaf(directory, member, root);
    if (!after || !sameIdentity(after, leaf) || bytes.length !== stat.size) throw new Error(`Power output identity changed after read: ${member}`);
    const item = { member, bytes, sha256: hash(bytes), size: bytes.length, ...identity(stat) };
    if (retainDescriptor) { retained = true; return { item, fd }; }
    return item;
  } finally { if (!retained) fs.closeSync(fd); }
}
// Confirmation is separate from the two payloads. Existing files alone never
// authorize ensureReports to retain a pair. Every byte is independently read
// through O_NOFOLLOW and matched to the last complete transaction receipt.
// Finalizer callers may retain the same descriptors that performed those reads.
export function confirmedPair(directory, { validate = () => true, retainOutputDescriptors = false } = {}) {
  const outputDescriptors = [];
  try {
    const root = rootIdentity(directory);
    const receipt = JSON.parse(readLeaf(directory, confirmationName, root).bytes);
    if (receipt.schema !== 1 || receipt.complete !== true || !/^[a-f0-9]{24}$/.test(receipt.invocation ?? '')
        || typeof receipt.blocked !== 'boolean' || typeof receipt.status !== 'string') throw new Error('Power output confirmation is incomplete');
    const failure = existingLeaf(directory, failureName, root) ? readLeaf(directory, failureName, root).sha256 : null;
    if ((receipt.failureDiagnosticSha256 ?? null) !== failure) throw new Error('Power output has an unacknowledged failed finalization');
    const outputs = reportNames.map(member => {
      const result = readLeaf(directory, member, root, { retainDescriptor: retainOutputDescriptors });
      if (!retainOutputDescriptors) return result;
      outputDescriptors.push(result.fd);
      return result.item;
    });
    for (const item of outputs) {
      const recorded = receipt.outputs?.[item.member];
      if (recorded?.sha256 !== item.sha256 || recorded?.bytes !== item.size || !sameIdentity(recorded, item)) throw new Error('Power output confirmation does not match retained bytes');
    }
    const json = JSON.parse(outputs[0].bytes);
    if (json.status !== receipt.status || (json.status === 'blocked-diagnostic-checks') !== receipt.blocked
        || !validate(json, outputs[1].bytes.toString('utf8'))) throw new Error('Power confirmed payload status or gates disagree');
    return { passed: true, receipt, outputs, ...(retainOutputDescriptors ? { outputDescriptors } : {}), root };
  } catch (error) {
    for (const fd of outputDescriptors) { try { fs.closeSync(fd); } catch {} }
    return { passed: false, reason: diagnostic(error) };
  }
}

// All injection points operate on owned small text staging files. Production
// uses exclusive/no-follow creation, then inode, byte and canonical checks,
// before atomic replacement of an ordinary nlink=1 destination.
export function finalizeReportPair(report, directory, { render, close,
  write = (_filename, text, options) => fs.writeFileSync(options.fd, text),
  remove = filename => fs.unlinkSync(filename), order = reportNames, rounds = 3 } = {}) {
  if (typeof render !== 'function' || typeof close !== 'function' || !Number.isInteger(rounds) || rounds < 1 || rounds > 3
      || order.length !== 2 || new Set(order).size !== 2 || order.some(member => !reportNames.includes(member))) throw new Error('Invalid bounded Power output finalizer configuration');
  const root = rootIdentity(directory), invocation = randomBytes(12).toString('hex');
  const owned = new Map(), ownedDescriptors = new Map(), stages = new Map(), attempts = Object.fromEntries([...reportNames, confirmationName, failureName].map(member => [member, 0]));
  const closeOwnedDescriptors = () => {
    for (const fd of ownedDescriptors.values()) { try { fs.closeSync(fd); } catch {} }
    ownedDescriptors.clear();
  };
  const failures = [], removalFailures = [], confirmations = Object.fromEntries(reportNames.map(member => [member, false]));
  let blocked = report.status === 'blocked-diagnostic-checks', outputFailure = false, generation = 0;
  const old = confirmedPair(directory, { retainOutputDescriptors: true });
  if (old.passed) {
    try {
      for (let index = 0; index < old.outputs.length; ++index) {
        const item = old.outputs[index], fd = old.outputDescriptors[index];
        owned.set(item.member, item); ownedDescriptors.set(item.member, fd);
      }
      const receipt = readLeaf(directory, confirmationName, root); owned.set(confirmationName, receipt);
    } catch (error) { closeOwnedDescriptors(); throw error; }
  }
  const fail = (member, error, operation = 'write') => {
    outputFailure = true; blocked = true; ++generation;
    const entry = { member, operation, reason: diagnostic(error) };
    failures.push(entry); close(report, `${member} ${operation}: ${entry.reason}`);
    for (const name of reportNames) confirmations[name] = false;
  };
  const safeRemove = (member, expected, operation = 'remove-unconfirmed') => {
    for (let attempt = 1; attempt <= 2; ++attempt) {
      try {
        const leaf = existingLeaf(directory, member, root);
        if (!leaf) return true;
        if (!sameIdentity(leaf, expected)) throw new Error('Refusing to remove an output whose identity is not owned by this transaction');
        remove(leaf.filename);
        if (existingLeaf(directory, member, root)) throw new Error('Output still exists after removal');
        return true;
      } catch (error) {
        removalFailures.push({ member, operation, attempt, reason: diagnostic(error) });
      }
    }
    return false;
  };
  const atomicWrite = (member, text) => {
    ++attempts[member];
    const bytes = Buffer.from(text);
    if (bytes.length > leafLimit(member)) throw new Error(`Power ${member} exceeds its byte cap`);
    const destination = () => {
      const leaf = existingLeaf(directory, member, root);
      if (leaf && (!owned.has(member) || !sameIdentity(leaf, owned.get(member)))) throw new Error(`Power output destination is not the captured owned ordinary file: ${member}`);
      return leaf;
    };
    destination(); // An absent leaf or the exact captured owned ordinary file.
    const stageName = `.${invocation}-${attempts[member]}-partial-${member}`;
    const stageFile = path.join(directory, stageName);
    let stageIdentity, descriptor;
    try {
      // A failing injected write may have created bytes before throwing. Record
      // its unique staging identity in finally, too, for bounded cleanup.
      const flag = fs.constants.O_RDWR | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW;
      descriptor = fs.openSync(stageFile, flag, 0o600);
      const opened = fs.fstatSync(descriptor);
      if (!ordinary(opened)) throw new Error('Power exclusive staging descriptor is not ordinary');
      stageIdentity = identity(opened); stages.set(stageName, stageIdentity);
      write(stageFile, text, { fd: descriptor, flag, mode: 0o600 });
      const afterWrite = fs.fstatSync(descriptor);
      if (!ordinary(afterWrite) || !sameIdentity(afterWrite, stageIdentity) || afterWrite.size !== bytes.length) throw new Error('Power staging descriptor changed during write');
      const stagedBytes = readDescriptor(descriptor, afterWrite.size);
      const stagePath = existingLeaf(directory, stageName, root), afterStageRead = fs.fstatSync(descriptor);
      if (!ordinary(afterStageRead) || !sameIdentity(afterStageRead, stageIdentity) || afterStageRead.size !== bytes.length
          || !stagePath || !sameIdentity(stagePath, stageIdentity) || stagedBytes.length !== bytes.length || hash(stagedBytes) !== hash(bytes)) throw new Error('Power staging bytes or captured identity differ from the requested payload');
      destination(); checkRoot(directory, root);
      fs.renameSync(stageFile, path.join(directory, member));
      stages.delete(stageName);
      const finalPath = existingLeaf(directory, member, root), finalStat = fs.fstatSync(descriptor);
      if (!ordinary(finalStat) || !sameIdentity(finalStat, stageIdentity) || finalStat.size !== bytes.length) throw new Error('Power final descriptor changed size or identity after replacement');
      const finalBytes = readDescriptor(descriptor, finalStat.size);
      const afterFinalRead = fs.fstatSync(descriptor), afterFinalPath = existingLeaf(directory, member, root);
      if (!ordinary(finalStat) || !sameIdentity(finalStat, stageIdentity) || !ordinary(afterFinalRead)
          || !sameIdentity(afterFinalRead, stageIdentity) || afterFinalRead.size !== bytes.length
          || !finalPath || !sameIdentity(finalPath, stageIdentity) || !afterFinalPath || !sameIdentity(afterFinalPath, stageIdentity)
          || finalBytes.length !== bytes.length || hash(finalBytes) !== hash(bytes)) throw new Error('Power final bytes or identity differ after replacement');
      const final = { member, bytes: finalBytes, sha256: hash(finalBytes), size: finalBytes.length, ...identity(afterFinalRead) };
      owned.set(member, final);
      if (reportNames.includes(member)) {
        const previous = ownedDescriptors.get(member);
        ownedDescriptors.set(member, descriptor); descriptor = undefined;
        if (previous !== undefined) { try { fs.closeSync(previous); } catch {} }
        return final;
      }
      fs.closeSync(descriptor); descriptor = undefined;
      return final;
    } finally {
      if (descriptor !== undefined) fs.closeSync(descriptor);
      try {
        const stage = existingLeaf(directory, stageName, root);
        if (stage) {
          stageIdentity ??= stage; stages.set(stageName, stageIdentity);
          if (safeRemove(stageName, stageIdentity, 'remove-staging')) stages.delete(stageName);
          else throw new Error('Power staging cleanup exhausted');
        }
      } catch (error) {
        removalFailures.push({ member: stageName, operation: 'staging-cleanup-refused', reason: diagnostic(error) });
        throw error;
      }
    }
  };
  const payloads = () => {
    if (blocked) close(report);
    const pair = render(report);
    for (const member of reportNames) if (typeof pair[member] !== 'string' || Buffer.byteLength(pair[member]) > leafLimit(member)) throw new Error(`Invalid or oversized Power payload: ${member}`);
    return pair;
  };
  for (let round = 0; round < rounds; ++round) {
    let pair;
    try { pair = payloads(); } catch (error) { fail('pair', error, 'render'); continue; }
    const startGeneration = generation;
    for (const member of order) {
      try {
        // Regenerate after any earlier failure. That makes blocked state sticky
        // in both file orders, including a write that wrote before throwing.
        pair = payloads();
        atomicWrite(member, pair[member]); confirmations[member] = true;
      } catch (error) { fail(member, error); }
    }
    if (generation !== startGeneration || !reportNames.every(member => confirmations[member])) continue;
    try {
      pair = payloads();
      const outputs = Object.fromEntries(reportNames.map(member => {
        const final = readLeaf(directory, member, root);
        const pinned = ownedDescriptors.get(member);
        if (pinned === undefined || !ordinary(fs.fstatSync(pinned)) || !sameIdentity(final, fs.fstatSync(pinned))
            || !sameIdentity(final, owned.get(member)) || final.sha256 !== hash(pair[member])
            || final.size !== Buffer.byteLength(pair[member])) throw new Error('Power pair bytes or captured identity changed before confirmation');
        return [member, { bytes: final.size, sha256: final.sha256, ...identity(final) }];
      }));
      atomicWrite(confirmationName, JSON.stringify({ schema: 1, invocation, complete: true, blocked,
        status: report.status, outputs,
        failureDiagnosticSha256: existingLeaf(directory, failureName, root) ? readLeaf(directory, failureName, root).sha256 : null }, null, 2) + '\n');
      const confirmation = confirmedPair(directory, { validate: value => value.status === report.status });
      if (!confirmation.passed) throw new Error(confirmation.reason);
      checkRoot(directory, root);
      if (!sameIdentity(confirmation.root, root)) throw new Error('Power complete-pair root identity differs');
      closeOwnedDescriptors();
      return { passed: !outputFailure && !report.omittedOversizedDiagnostic, blocked, confirmed: { ...confirmations },
        complete: true, attempts, failures, removalFailures };
    } catch (error) { fail(confirmationName, error); }
  }
  close(report); blocked = true;
  for (const member of [...reportNames, confirmationName]) {
    if (owned.has(member)) safeRemove(member, owned.get(member));
    else {
      try {
        if (existingLeaf(directory, member, root)) removalFailures.push({ member, operation: 'unowned-output-preserved', reason: 'Existing output identity was never confirmed as owned; it cannot be trusted as this invocation result' });
      } catch (error) { removalFailures.push({ member, operation: 'unsafe-output-preserved', reason: diagnostic(error) }); }
    }
    if (reportNames.includes(member)) confirmations[member] = false;
  }
  const evidence = { schema: 1, invocation, complete: false, blocked: true, status: report.status,
    confirmed: confirmations, attempts, failures, removalFailures, staleOutputsTrusted: false };
  // This diagnostic has the same cap, canonical, exclusive and no-follow guards
  // as every other attempt. If even it fails, bounded diagnostics are returned
  // to the CLI/stderr; no receipt authorizes retained success bytes.
  let diagnosticSaved = false;
  for (let attempt = 0; attempt < 2; ++attempt) {
    try { atomicWrite(failureName, JSON.stringify(evidence, null, 2) + '\n'); diagnosticSaved = true; break; }
    catch (error) { failures.push({ member: failureName, operation: 'write-failure-diagnostic', reason: diagnostic(error) }); }
  }
  closeOwnedDescriptors();
  return { passed: false, blocked: true, complete: false, confirmed: confirmations, attempts,
    failures, removalFailures, diagnosticSaved, evidence };
}
