import * as fs from 'node:fs';
import * as path from 'node:path';
import { createHash } from 'node:crypto';

export const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
export const jsonBytes = value => Buffer.from(`${JSON.stringify(value, null, 2)}\n`);
export const LOCAL_TEMP = '/data/data/com.termux/files/usr/tmp/opencode';
export const OUTPUT_LIMITS = { bytes: 512 * 1024 * 1024, files: 6000, fileBytes: 64 * 1024 * 1024 };

function statIdentity(stat, kind, filename) {
  const values = [stat.dev, stat.ino, stat.nlink, stat.mode];
  if (values.some(value => !Number.isSafeInteger(value)) || stat.dev < 0 || stat.ino <= 0 || stat.nlink <= 0) throw new Error(`Invalid filesystem identity: ${filename}`);
  if (stat.isSymbolicLink()) throw new Error(`Symlink component: ${filename}`);
  if (kind === 'file' && stat.nlink !== 1) throw new Error(`Expected regular file with one link: ${filename}`);
  if (kind === 'directory' && !stat.isDirectory() || kind === 'file' && !stat.isFile()) throw new Error(`Filesystem type identity differs: ${filename}`);
  return { dev: stat.dev, ino: stat.ino, kind, nlink: stat.nlink, size: stat.size };
}

// A directory's nlink is positive metadata, not a stable identity: creating a
// child can change it, and shared ancestors can change during other jobs. Some
// filesystems also report a constant 1. Keep dev/positive ino/type stable and
// detect unreserved children by enumeration. Ordinary files still require 1.
const sameDirectory = (a, b) => a.dev === b.dev && a.ino === b.ino && a.kind === b.kind;

export function noSymlinks(filename, { missing = false, directory = false, lstatSync = fs.lstatSync } = {}) {
  if (!path.isAbsolute(filename) || filename !== path.resolve(filename)) throw new Error('Expected canonical absolute path');
  const parts = filename.split(path.sep).filter(Boolean); let current = path.parse(filename).root;
  for (let i = 0; i < parts.length; i++) {
    current = path.join(current, parts[i]);
    let stat;
    try { stat = lstatSync(current); } catch (error) { if (missing && error.code === 'ENOENT') return filename; throw error; }
    if (i < parts.length - 1 || directory) statIdentity(stat, 'directory', current);
    else statIdentity(stat, 'file', current);
  }
  return filename;
}

export function inside(filename, root) {
  if (!root || !path.isAbsolute(root) || !path.isAbsolute(filename)) throw new Error('Absolute approved root and path required');
  const relative = path.relative(path.resolve(root), path.resolve(filename));
  if (!relative || relative === '..' || relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative)) throw new Error('Path must be strictly inside approved storage');
  return path.resolve(filename);
}

export function confinedOutput(out, env = process.env) {
  const target = inside(out, env.RUNNER_TEMP);
  noSymlinks(path.resolve(env.RUNNER_TEMP), { directory: true }); noSymlinks(target, { missing: true, directory: true });
  if (fs.existsSync(target)) throw new Error('Output directory already exists');
  return target;
}

export function readBounded(filename, limit) {
  noSymlinks(filename);
  const fd = fs.openSync(filename, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
  try {
    const before = fs.fstatSync(fd);
    if (!before.isFile() || before.nlink !== 1 || before.size > limit) throw new Error('Input is not a bounded single-link regular file');
    const bytes = Buffer.alloc(before.size + 1); const count = fs.readSync(fd, bytes, 0, bytes.length, 0), after = fs.fstatSync(fd);
    if (count !== before.size || after.size !== before.size || after.mtimeMs !== before.mtimeMs || after.ctimeMs !== before.ctimeMs) throw new Error('Input changed during bounded read');
    return bytes.subarray(0, count);
  } finally { fs.closeSync(fd); }
}

export class Integrity {
  constructor() { this.records = new Map(); }
  add(filename, limit, expected = {}) {
    const bytes = readBounded(filename, limit), digest = sha256(bytes);
    if (expected.bytes !== undefined && bytes.length !== expected.bytes || expected.sha256 && digest !== expected.sha256) throw new Error(`Pinned identity differs: ${filename}`);
    const record = { path: filename, bytes: bytes.length, sha256: digest, limit };
    const previous = this.records.get(filename);
    if (previous && (previous.sha256 !== digest || previous.bytes !== bytes.length)) throw new Error(`Registered input changed: ${filename}`);
    this.records.set(filename, record); return bytes;
  }
  check() {
    const results = [];
    for (const record of this.records.values()) {
      try {
        const bytes = readBounded(record.path, record.limit);
        results.push({ path: record.path, bytes: record.bytes, sha256: record.sha256, unchanged: bytes.length === record.bytes && sha256(bytes) === record.sha256 });
      } catch (error) { results.push({ path: record.path, unchanged: false, error: error.message }); }
    }
    return { checked: results.length, unchanged: results.every(r => r.unchanged), files: results };
  }
}

// The budget is sticky: catching an exhaustion error cannot revive this writer.
export class Output {
  constructor(root, limits = OUTPUT_LIMITS, { lstatSync = fs.lstatSync } = {}) {
    this.root = path.resolve(root); this.limits = limits; this.failed = false; this.owned = new Map(); this.directories = new Map(); this.reservations = new Map();
    this.lstatSync = lstatSync;
    this.captureDirectoryChain(this.root); this.scan();
  }
  captureDirectoryChain(target) {
    const chain = []; let current = path.parse(target).root;
    chain.push(current);
    for (const part of target.slice(current.length).split(path.sep).filter(Boolean)) { current = path.join(current, part); chain.push(current); }
    for (const filename of chain) {
      const identity = statIdentity(this.lstatSync(filename), 'directory', filename);
      const previous = this.directories.get(filename);
      if (previous && !sameDirectory(previous, identity)) throw new Error(`Output ancestor identity changed: ${filename}`);
      if (!previous) this.directories.set(filename, identity);
    }
  }
  assertDirectories() {
    try {
      for (const [filename, expected] of this.directories) {
        const actual = statIdentity(this.lstatSync(filename), 'directory', filename);
        if (!sameDirectory(actual, expected)) throw new Error(`Output directory was substituted: ${filename}`);
      }
    } catch (error) { this.failed = true; throw error; }
  }
  scan() {
    if (this.failed) throw new Error('Output budget already exhausted/invalid');
    try {
      this.assertDirectories(); let bytes = 0, files = 0;
      for (const [filename, expected] of this.owned) {
        const stat = statIdentity(this.lstatSync(filename), 'file', filename);
        if (stat.nlink !== 1 || stat.dev !== expected.dev || stat.ino !== expected.ino
            || stat.size !== expected.bytes || sha256(readBounded(filename, this.limits.fileBytes)) !== expected.sha256) throw new Error('Owned output file changed or was substituted; foreign bytes preserved');
      }
      const queue = [this.root];
      while (queue.length) {
        for (const entry of fs.readdirSync(queue.shift(), { withFileTypes: true })) {
          const filename = path.join(entry.parentPath ?? entry.path, entry.name), stat = this.lstatSync(filename);
          statIdentity(stat, stat.isDirectory() ? 'directory' : 'file', filename);
          if (++files > this.limits.files || stat.isSymbolicLink()) throw new Error('Output file count/symlink limit exceeded');
          if (stat.isDirectory()) {
            const expected = this.directories.get(filename), identity = statIdentity(stat, 'directory', filename);
            if (expected && !sameDirectory(expected, identity)) throw new Error(`Output directory identity changed: ${filename}`);
            if (!expected && this.initialized) throw new Error(`Unreserved output directory appeared: ${filename}`);
            if (!expected) this.directories.set(filename, identity);
            queue.push(filename);
          }
          else if (!stat.isFile() || stat.nlink !== 1 || stat.size > this.limits.fileBytes || (bytes += stat.size) > this.limits.bytes) throw new Error('Output byte/type/link limit exceeded');
        }
      }
      this.assertDirectories();
      this.initialized = true;
      return { bytes, files };
    } catch (error) { this.failed = true; throw error; }
  }
  filename(member) { return inside(path.resolve(this.root, member), this.root); }
  mkdir(member) {
    const filename = this.filename(member); this.scan(); noSymlinks(filename, { missing: true, directory: true, lstatSync: this.lstatSync });
    const relative = path.relative(this.root, filename), parts = relative ? relative.split(path.sep) : [];
    let current = this.root;
    for (const part of parts) {
      const child = path.join(current, part), expectedChild = this.directories.get(child);
      if (expectedChild) {
        const actual = statIdentity(this.lstatSync(child), 'directory', child);
        if (!sameDirectory(actual, expectedChild)) { this.failed = true; throw new Error(`Output directory identity changed: ${child}`); }
        current = child; continue;
      }
      this.assertDirectories();
      const before = statIdentity(this.lstatSync(current), 'directory', current);
      fs.mkdirSync(child, { mode: 0o700 });
      const after = statIdentity(this.lstatSync(current), 'directory', current);
      if (!sameDirectory(after, before)) { this.failed = true; throw new Error(`Output parent identity changed during mkdir: ${current}`); }
      this.directories.set(current, after);
      const created = statIdentity(this.lstatSync(child), 'directory', child);
      this.directories.set(child, created); current = child;
    }
    this.assertDirectories();
    this.scan(); return filename;
  }
  reserveMany(members) {
    if (!Array.isArray(members) || !members.length || members.length > 8) throw new Error('Invalid compiler output reservation set');
    const filenames = members.map(member => this.filename(member));
    if (new Set(filenames).size !== filenames.length) throw new Error('Duplicate compiler output reservation');
    this.scan();
    for (const filename of filenames) {
      if (this.reservations.has(filename) || this.owned.has(filename)) throw new Error(`Output destination already owned: ${filename}`);
      if (path.dirname(filename) !== this.root) this.mkdir(path.relative(this.root, path.dirname(filename)));
      this.assertDirectories(); noSymlinks(filename, { missing: true, lstatSync: this.lstatSync });
      try { this.lstatSync(filename); this.failed = true; throw new Error(`Compiler output destination is foreign/pre-existing; preserved: ${filename}`); }
      catch (error) { if (error.code !== 'ENOENT') { if (!this.failed) this.failed = true; throw error; } }
    }
    const created = [];
    try {
      for (const filename of filenames) {
        this.assertDirectories();
        const fd = fs.openSync(filename, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600);
        let identity;
        try {
          identity = statIdentity(fs.fstatSync(fd), 'file', filename);
          fs.fsyncSync(fd);
        } finally { fs.closeSync(fd); }
        const pathIdentity = statIdentity(this.lstatSync(filename), 'file', filename);
        if (identity.dev !== pathIdentity.dev || identity.ino !== pathIdentity.ino) throw new Error(`Reserved compiler output identity changed: ${filename}`);
        const reservation = { path: filename, ...identity, member: path.relative(this.root, filename), committed: false };
        this.reservations.set(filename, reservation); this.owned.set(filename, { ...identity, bytes: 0, sha256: sha256(Buffer.alloc(0)), reserved: true }); created.push(reservation);
      }
      this.assertDirectories(); this.scan(); return created;
    } catch (error) { this.failed = true; throw error; }
  }
  reserve(member) { return this.reserveMany([member])[0]; }
  finishReservations(reservations) {
    try {
      this.assertDirectories();
      for (const reservation of reservations) {
        if (this.reservations.get(reservation.path) !== reservation || reservation.committed) throw new Error('Compiler output reservation is not active');
        const current = statIdentity(this.lstatSync(reservation.path), 'file', reservation.path);
        if (current.dev !== reservation.dev || current.ino !== reservation.ino || current.kind !== reservation.kind || current.nlink !== 1) {
          throw new Error(`Compiler output ownership changed before commit: ${reservation.path}`);
        }
        const bytes = readBounded(reservation.path, this.limits.fileBytes);
        const after = statIdentity(this.lstatSync(reservation.path), 'file', reservation.path);
        if (after.dev !== reservation.dev || after.ino !== reservation.ino || after.nlink !== 1) throw new Error(`Compiler output changed during commit: ${reservation.path}`);
        this.owned.set(reservation.path, { dev: reservation.dev, ino: reservation.ino, nlink: 1, kind: 'file', bytes: bytes.length, sha256: sha256(bytes), reserved: false });
        reservation.committed = true; this.reservations.delete(reservation.path);
      }
      this.assertDirectories(); this.scan();
    } catch (error) { this.failed = true; throw error; }
  }
  write(member, value, { replace = false } = {}) {
    const filename = this.filename(member), bytes = Buffer.isBuffer(value) ? value : Buffer.from(value);
    const current = this.scan();
    if (bytes.length > this.limits.fileBytes || current.bytes + bytes.length > this.limits.bytes || current.files + 1 > this.limits.files) {
      this.failed = true; throw new Error('Output byte/file limit exceeded before write');
    }
    if (path.dirname(filename) !== this.root) this.mkdir(path.relative(this.root, path.dirname(filename)));
    this.assertDirectories(); noSymlinks(filename, { missing: true, lstatSync: this.lstatSync });
    const expected = this.owned.get(filename);
    if (replace && fs.existsSync(filename) && !expected) throw new Error('Unowned output replacement refused; foreign file preserved');
    this.assertDirectories();
    const fd = fs.openSync(filename, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_NOFOLLOW
      | (replace ? 0 : fs.constants.O_EXCL), 0o600);
    try {
      const stat = statIdentity(fs.fstatSync(fd), 'file', filename);
      if (expected && (stat.dev !== expected.dev || stat.ino !== expected.ino)) throw new Error('Output file identity changed; foreign file preserved');
      this.assertDirectories();
      const named = statIdentity(this.lstatSync(filename), 'file', filename);
      if (named.dev !== stat.dev || named.ino !== stat.ino) throw new Error('Output pathname changed before write; foreign file preserved');
      if (replace) fs.ftruncateSync(fd, 0);
      fs.writeFileSync(fd, bytes);
    } finally { fs.closeSync(fd); }
    this.assertDirectories();
    const stat = statIdentity(this.lstatSync(filename), 'file', filename), readback = readBounded(filename, this.limits.fileBytes);
    if (stat.nlink !== 1 || expected && (stat.dev !== expected.dev || stat.ino !== expected.ino) || !readback.equals(bytes)) throw new Error('Output write ownership/readback failed; foreign bytes preserved');
    this.owned.set(filename, { dev: stat.dev, ino: stat.ino, nlink: 1, kind: 'file', bytes: readback.length, sha256: sha256(readback), reserved: false });
    this.assertDirectories();
    this.scan(); return filename;
  }
}

// These reports are owned from their first exclusive write. Their guard checks
// only their own files and the pinned directory chain, so invalid native output
// cannot suppress failure evidence. It never adopts an Output-owned file.
export class DiagnosticOutput extends Output {
  // Output.write conservatively counts the old and replacement bytes/entry.
  constructor(root) { super(root, { bytes: 16 * 1024 * 1024, files: 5, fileBytes: 4 * 1024 * 1024 }); }
  filename(member) {
    if (!['selinux-q-platform-build.json', 'input-integrity.json', 'summary.md', 'error.txt'].includes(member)) throw new Error('Unexpected diagnostic member');
    return super.filename(member);
  }
  scan() {
    if (this.failed) throw new Error('Diagnostic output already invalid');
    try {
      this.assertDirectories(); let bytes = 0;
      for (const [filename, expected] of this.owned) {
        const actual = statIdentity(this.lstatSync(filename), 'file', filename);
        if (actual.dev !== expected.dev || actual.ino !== expected.ino || actual.size !== expected.bytes
            || sha256(readBounded(filename, this.limits.fileBytes)) !== expected.sha256) throw new Error('Diagnostic output changed or was substituted; foreign bytes preserved');
        bytes += actual.size;
      }
      if (bytes > this.limits.bytes || this.owned.size > this.limits.files) throw new Error('Diagnostic output budget exceeded');
      this.assertDirectories(); return { bytes, files: this.owned.size };
    } catch (error) { this.failed = true; throw error; }
  }
  write(member, value) {
    try {
      // An unowned name always uses O_EXCL, including after a failed native run.
      return super.write(member, value, { replace: this.owned.has(this.filename(member)) });
    } catch (error) { this.failed = true; throw error; }
  }
}

export async function runReservedCommand(output, members, invoke) {
  if (!members.length) output.scan();
  const reservations = members.length ? output.reserveMany(members) : [];
  let result, invocationError, invocationFailed = false;
  try { result = await invoke(reservations); }
  catch (error) { invocationError = error; invocationFailed = true; }
  try {
    if (reservations.length) output.finishReservations(reservations);
    else output.scan();
  } catch (error) {
    // Ownership failure remains fatal, while the already collected child result
    // and any simultaneous invocation exception survive finalization.
    error.commandResult = result;
    if (invocationFailed) error.invocationError = invocationError;
    throw error;
  }
  if (invocationFailed) throw invocationError;
  return result;
}

// Compiler drivers may create and rename their own output files. Give each
// invocation an empty private directory, then copy validated bytes through the
// descriptors of our unchanged final reservations. Never adopt a new final inode.
export async function runStagedCommand(output, members, invoke) {
  if (!members.length) return runReservedCommand(output, members, invoke);
  const reservations = output.reserveMany(members), parent = path.dirname(output.root);
  const ancestors = new Map();
  for (let current = parent; ; current = path.dirname(current)) {
    ancestors.set(current, statIdentity(fs.lstatSync(current), 'directory', current));
    if (current === path.dirname(current)) break;
  }
  let directory, directoryFd, directoryIdentity, result, invocationError;
  const opened = [], finals = new Map();
  const checkDirectory = () => {
    output.assertDirectories();
    for (const [filename, expected] of ancestors) {
      if (!sameDirectory(statIdentity(fs.lstatSync(filename), 'directory', filename), expected)) throw new Error('Compiler staging ancestor was substituted');
    }
    const named = fs.lstatSync(directory), pinned = fs.fstatSync(directoryFd);
    if (!sameDirectory(statIdentity(named, 'directory', directory), directoryIdentity)
        || !sameDirectory(statIdentity(pinned, 'directory', directory), directoryIdentity)
        || (named.mode & 0o777) !== 0o700 || named.uid !== process.getuid()) throw new Error('Compiler staging directory identity/owner/mode changed');
  };
  const identity = stat => [stat.dev, stat.ino, stat.nlink, stat.mode, stat.uid, stat.gid, stat.size, stat.mtimeMs, stat.ctimeMs].join(':');
  const verifySource = item => {
    checkDirectory();
    const named = fs.lstatSync(item.path), pinned = fs.fstatSync(item.fd);
    statIdentity(named, 'file', item.path); statIdentity(pinned, 'file', item.path);
    if (identity(named) !== item.identity || identity(pinned) !== item.identity) throw new Error('Compiler staging source changed after descriptor binding');
  };
  const verifyFinal = item => {
    checkDirectory();
    const named = fs.lstatSync(item.reservation.path), pinned = fs.fstatSync(item.fd);
    statIdentity(named, 'file', item.reservation.path); statIdentity(pinned, 'file', item.reservation.path);
    if (identity(named) !== item.identity || identity(pinned) !== item.identity) throw new Error('Final compiler reservation changed during staged copy');
  };
  try {
    noSymlinks(parent, { directory: true });
    directory = fs.mkdtempSync(path.join(parent, 'selinux-q-compiler-')); fs.chmodSync(directory, 0o700);
    directoryFd = fs.openSync(directory, fs.constants.O_RDONLY | fs.constants.O_DIRECTORY | fs.constants.O_NOFOLLOW);
    directoryIdentity = statIdentity(fs.fstatSync(directoryFd), 'directory', directory); checkDirectory();
    const targets = reservations.map((reservation, index) => ({ finalPath: reservation.path,
      path: path.join(directory, `${index}-${path.basename(reservation.path)}`) }));
    if (fs.readdirSync(directory).length) throw new Error('Compiler staging must start empty');
    // Retain each final inode before the child starts, including failed commands.
    // An unlinked reservation cannot be recycled while this descriptor is open.
    for (const reservation of reservations) {
      checkDirectory();
      const fd = fs.openSync(reservation.path, fs.constants.O_RDWR | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
      const item = { reservation, fd }; opened.push(item);
      const pinned = fs.fstatSync(fd); statIdentity(pinned, 'file', reservation.path);
      if (pinned.dev !== reservation.dev || pinned.ino !== reservation.ino || pinned.size !== 0) throw new Error('Final compiler reservation changed before child invocation');
      item.identity = identity(pinned); item.mode = pinned.mode; item.uid = pinned.uid; item.gid = pinned.gid;
      verifyFinal(item); finals.set(reservation.path, item);
    }
    try { result = await invoke(targets); } catch (error) { invocationError = error; }
    checkDirectory();
    for (const reservation of reservations) {
      const current = statIdentity(fs.lstatSync(reservation.path), 'file', reservation.path);
      if (current.dev !== reservation.dev || current.ino !== reservation.ino || current.size !== 0) {
        throw new Error(`Compiler output ownership changed before staged commit: ${reservation.path}`);
      }
    }
    for (const item of finals.values()) verifyFinal(item);
    const currentOutput = output.scan();
    const expected = new Set(targets.map(target => path.basename(target.path))), names = fs.readdirSync(directory);
    if (names.length > targets.length || names.some(name => !expected.has(name))) throw new Error('Unexpected compiler staging entry');
    let total = 0;
    const complete = result?.status === 0 && !result.signal && !result.error && !invocationError;
    for (const target of targets) {
      if (!names.includes(path.basename(target.path))) {
        if (complete) throw new Error('Successful compiler omitted a staged output');
        continue; // Failed commands may produce no file; the final reservation stays empty.
      }
      checkDirectory();
      const before = fs.lstatSync(target.path); statIdentity(before, 'file', target.path);
      if (before.uid !== process.getuid() || before.dev !== directoryIdentity.dev || before.size > output.limits.fileBytes
          || (total += before.size) > output.limits.bytes) throw new Error('Compiler staging owner/device/byte limit differs');
      const fd = fs.openSync(target.path, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
      const item = { ...target, fd, identity: identity(before) }; opened.push(item); verifySource(item);
      const bytes = Buffer.alloc(before.size); let read = 0;
      while (read < bytes.length) { const count = fs.readSync(fd, bytes, read, bytes.length - read, read); if (!count) throw new Error('Short compiler staging read'); read += count; }
      if (fs.readSync(fd, Buffer.alloc(1), 0, 1, read) !== 0) throw new Error('Compiler staging grew during read');
      verifySource(item); item.bytes = bytes; item.sha256 = sha256(bytes);
    }
    if (currentOutput.bytes + total > output.limits.bytes) throw new Error('Compiler staging exceeds remaining output byte limit');
    for (const item of finals.values()) verifyFinal(item);
    const transfers = [];
    for (const item of opened.filter(item => item.path)) {
      verifySource(item);
      const target = finals.get(item.finalPath), reservation = target.reservation;
      verifyFinal(target);
      fs.writeFileSync(target.fd, item.bytes); fs.fsyncSync(target.fd); verifySource(item);
      const written = fs.fstatSync(target.fd); statIdentity(written, 'file', reservation.path);
      if (written.dev !== reservation.dev || written.ino !== reservation.ino || written.size !== item.bytes.length
          || written.mode !== target.mode || written.uid !== target.uid || written.gid !== target.gid) throw new Error('Final compiler reservation metadata changed during staged copy');
      target.identity = identity(written); verifyFinal(target);
      const readback = Buffer.alloc(item.bytes.length); let read = 0;
      while (read < readback.length) { const count = fs.readSync(target.fd, readback, read, readback.length - read, read); if (!count) throw new Error('Short final compiler reservation readback'); read += count; }
      verifyFinal(target);
      if (sha256(readback) !== item.sha256) throw new Error('Final compiler reservation copy/readback differs');
      transfers.push({ destination: reservation.member, bytes: item.bytes.length, sha256: item.sha256,
        stagedDescriptorVerified: true, finalReservationInodePreserved: true });
    }
    output.finishReservations(reservations);
    for (const item of opened.filter(item => item.path)) {
      if (output.owned.get(item.finalPath)?.sha256 !== item.sha256) throw new Error('Committed compiler bytes differ from staged measurement');
    }
    for (const item of finals.values()) verifyFinal(item);
    for (const item of opened.filter(item => item.path)) { verifySource(item); fs.unlinkSync(item.path); }
    checkDirectory(); if (fs.readdirSync(directory).length) throw new Error('Compiler staging changed during cleanup');
    fs.rmdirSync(directory); directory = undefined;
    if (invocationError) throw invocationError;
    return { ...result, outputStaging: { privateDirectory: true, files: transfers, absentOutputs: reservations.length - transfers.length,
      cleaned: true, finalReservationInodesPreserved: true, finalReservationDescriptorsRetained: true } };
  } catch (error) {
    if (error !== invocationError) output.failed = true;
    error.commandResult = result;
    if (invocationError && error !== invocationError) error.invocationError = invocationError;
    throw error;
  } finally {
    for (const item of opened) fs.closeSync(item.fd);
    if (directoryFd !== undefined) fs.closeSync(directoryFd);
  }
}

export function parseDepfile(text, target) {
  if (Buffer.byteLength(text) > 2 * 1024 * 1024 || /\0|\r/.test(text)) throw new Error('Invalid/oversized depfile');
  const flat = text.replace(/\\\n/g, ''); const colon = flat.indexOf(':');
  if (colon < 0 || flat.indexOf(':', colon + 1) !== -1 || flat.slice(0, colon).trim() !== target) throw new Error('Depfile target differs');
  const words = []; let word = '';
  for (let i = colon + 1; i < flat.length; i++) {
    const c = flat[i];
    if (c === '\\') { const n = flat[++i]; if (!n || !/[\\ #\t]/.test(n)) throw new Error('Unsupported depfile escape'); word += n; }
    else if (/\s/.test(c)) { if (word) { words.push(word); word = ''; } }
    else if ('#$'.includes(c)) throw new Error('Unsupported depfile expansion/comment');
    else word += c;
  }
  if (word) words.push(word);
  if (!words.length || words.length > 4096) throw new Error('Depfile dependency count differs');
  return [...new Set(words)];
}

export function sealOutput(output, metadata) {
  output.scan();
  const records = [], queue = [output.root];
  while (queue.length) {
    const directory = queue.shift();
    for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
      const filename = path.join(directory, entry.name);
      if (entry.isDirectory()) queue.push(filename);
      else {
        const bytes = readBounded(filename, output.limits.fileBytes);
        records.push({ path: path.relative(output.root, filename), bytes: bytes.length, sha256: sha256(bytes) });
      }
    }
  }
  records.sort((a, b) => a.path.localeCompare(b.path));
  const manifest = jsonBytes({ schema: 1, files: records });
  output.write('output-manifest.json', manifest);
  const completion = { schema: 1, ...metadata, outputManifestBytes: manifest.length, outputManifestSha256: sha256(manifest), report: 'selinux-q-platform-build.json', summary: 'summary.md' };
  output.write('completion.json', jsonBytes(completion)); output.scan();
  // Re-read the pair and every referenced file; report/summary/manifest cannot be selected independently.
  verifySealedOutput(output.root); return completion;
}

export function verifySealedOutput(root) {
  noSymlinks(root, { directory: true });
  const completion = JSON.parse(readBounded(path.join(root, 'completion.json'), 16384));
  const bytes = readBounded(path.join(root, 'output-manifest.json'), 2 * 1024 * 1024);
  if (completion.schema !== 1 || completion.outputManifestBytes !== bytes.length || completion.outputManifestSha256 !== sha256(bytes)
      || completion.report !== 'selinux-q-platform-build.json' || completion.summary !== 'summary.md') throw new Error('Completion/manifest identity differs');
  const manifest = JSON.parse(bytes), names = new Set();
  if (manifest.schema !== 1 || !Array.isArray(manifest.files) || manifest.files.length > OUTPUT_LIMITS.files) throw new Error('Output manifest shape differs');
  let totalBytes = 0;
  for (const record of manifest.files) {
    if (typeof record.path !== 'string' || !/^[A-Za-z0-9_.+/-]+$/.test(record.path) || record.path !== path.posix.normalize(record.path) || path.isAbsolute(record.path) || names.has(record.path)
        || ['completion.json', 'output-manifest.json'].includes(record.path) || !Number.isSafeInteger(record.bytes) || record.bytes < 0 || record.bytes > OUTPUT_LIMITS.fileBytes
        || (totalBytes += record.bytes) > OUTPUT_LIMITS.bytes || !/^[0-9a-f]{64}$/.test(record.sha256)) throw new Error('Unsafe/duplicate sealed output record');
    const filename = inside(path.resolve(root, record.path), root), current = readBounded(filename, OUTPUT_LIMITS.fileBytes);
    if (current.length !== record.bytes || sha256(current) !== record.sha256) throw new Error(`Sealed output changed: ${record.path}`);
    names.add(record.path);
  }
  if (!names.has(completion.report) || !names.has(completion.summary)) throw new Error('Sealed output pair is incomplete');
  const report = JSON.parse(readBounded(path.join(root, completion.report), 4 * 1024 * 1024));
  const summary = readBounded(path.join(root, completion.summary), 65536).toString('utf8');
  if (report.schema !== 2 || completion.status !== report.status || completion.inputIntegrityUnchanged !== report.inputIntegrity?.unchanged
      || completion.nativeBuildExecuted !== report.nativeBuildExecuted || completion.libraryBuiltBothAbis !== report.libraryBuiltBothAbis
      || completion.dynamicAbiChecksPassedBothAbis !== report.dynamicAbiChecksPassedBothAbis || !summary.includes(`Status: ${report.status}.`)) throw new Error('Sealed report/summary/completion facts differ');
  for (const gate of ['readyToPackage', 'readyToFlash', 'deviceBootTested', 'phonePartitionsWritten', 'policyLoadValidated', 'currentPhoneSelinuxChanged',
    'strictPolicyGate', 'historicalNeverallowSolved', 'sourcePatchIntegratedInRom', 'fullQInitBuildValidated', 'consumersRelinked', 'romNamespaceValidated']) {
    if (report[gate] !== false) throw new Error('Sealed readiness gate differs');
  }
  if (report.dynamicAbiChecksPassedBothAbis && (!report.libraryBuiltBothAbis || !report.nativeBuildExecuted)
      || report.libraryBuiltBothAbis && !report.nativeBuildExecuted) throw new Error('Sealed build evidence contradicts execution scope');
  const actual = [], queue = [root]; let entryCount = 0;
  while (queue.length) {
    const directory = queue.shift();
    for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
      const filename = path.join(directory, entry.name);
      if (entry.isDirectory()) { noSymlinks(filename, { directory: true }); queue.push(filename); }
      else { noSymlinks(filename); actual.push(path.relative(root, filename)); }
      if (++entryCount > OUTPUT_LIMITS.files) throw new Error('Sealed output count exceeds limit');
    }
  }
  if (actual.length !== names.size + 2 || actual.some(n => !names.has(n) && !['completion.json', 'output-manifest.json'].includes(n))) throw new Error('Unrecorded sealed output files');
  return completion;
}
