import assert from 'node:assert/strict';
import test from 'node:test';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { tmpdir } from 'node:os';
import { EventEmitter } from 'node:events';
import { ABIS, VARIANTS, SELECTED_REPOSITORY, pins, requireHosted, parseOptions, buildFlags, closedGates,
  validateAndroidBp, validateCacheManifest, explicitLinkArgs, consumedHeaders } from '../scripts/selinux-q-platform-build.mjs';
import { parseElf, elfHash, compareExports, inspectDependencyClosure } from '../compat/selinux-q-platform-build/elf.mjs';
import { LOCAL_TEMP, Output, DiagnosticOutput, Integrity, noSymlinks, confinedOutput, readBounded, parseDepfile, sha256, sealOutput, verifySealedOutput } from '../compat/selinux-q-platform-build/io.mjs';
import { runReservedCommand, runStagedCommand } from '../compat/selinux-q-platform-build/io.mjs';
import { runCompiler, compileVariant, syntaxProbes, checkpointNativeBuild, finalizeBuildReport } from '../scripts/selinux-q-platform-build.mjs';
import { verifyTree, gitHash, safeMember, aliasTarget, Gitiles, frozenBackport, boundedFetch, downloadBackportInputs, sourceCachePaths, MAX_FILE_BYTES } from '../compat/selinux-q-platform-build/sources.mjs';

// These are synthetic test fixtures. The production Android-only preparation
// root remains LOCAL_TEMP; Linux fixtures use their host's temporary directory.
const fixtureRoot = process.platform === 'android' ? LOCAL_TEMP : tmpdir();
function temporary(fn) {
  const root = fs.mkdtempSync(path.join(fixtureRoot, 'selinux-q-boundary-'));
  const cleanup = () => fs.rmSync(root, { recursive: true, force: true });
  try {
    const result = fn(root);
    if (result && typeof result.then === 'function') return result.finally(cleanup);
    cleanup(); return result;
  } catch (error) { cleanup(); throw error; }
}
const symbol = (name, extra = {}) => ({ name, version: null, provider: null, default: true, binding: 'GLOBAL', type: 'FUNC', visibility: 'DEFAULT', size: 0, ...extra });
const library = (soname, extra = {}) => ({ soname, abi: 'ELF64-machine183', needed: [], imports: [], exports: [], unsupported: [], flags1: 0, filterTags: [], ...extra });

// This fixture exists only in a Buffer. It is never written as an ELF file or executed.
// It models the actual independent ELF32/ELF64 loader tables, including versions and SysV lookup chains.
function elfFixture(wide = true) {
  const b = Buffer.alloc(4096), base = 0x10000, stride = wide ? 24 : 16, sections = [];
  const w16 = (o, n) => b.writeUInt16LE(n, o), w32 = (o, n) => b.writeUInt32LE(n >>> 0, o);
  const word = (o, n) => wide ? b.writeBigUInt64LE(BigInt(n), o) : w32(o, n);
  b.set([0x7f, 69, 76, 70, wide ? 2 : 1, 1, 1]); w16(16, 3); w16(18, wide ? 183 : 40); w32(20, 1);
  word(wide ? 32 : 28, 64); word(wide ? 40 : 32, 3000);
  w16(wide ? 52 : 40, wide ? 64 : 52); w16(wide ? 54 : 42, wide ? 56 : 32); w16(wide ? 56 : 44, 2);
  w16(wide ? 58 : 46, wide ? 64 : 40); w16(wide ? 60 : 48, 10);
  w32(wide ? 48 : 36, wide ? 0 : 0x05000200);
  const strings = ['libselinux.so', 'libc.so', 'fn', 'data', 'api', 'Q_DEF', 'Q_API', 'libdl.so', 'api_other', 'Q_MORE', 'Q_EXTRA']; let cursor = 257; const names = {};
  for (const s of strings) { names[s] = cursor - 256; b.write(s, cursor); cursor += Buffer.byteLength(s) + 1; }
  const strSize = cursor - 256;
  const section = (index, type, offset, size, { flags = 2, link = 1, info = 0, entrySize = 0 } = {}) => {
    const s = { index, type, offset, size, flags, link, info, entrySize }; sections[index] = s;
    const o = 3000 + index * (wide ? 64 : 40); w32(o + 4, type); word(o + 8, flags); word(o + (wide ? 16 : 12), base + offset);
    word(o + (wide ? 24 : 16), offset); word(o + (wide ? 32 : 20), size); w32(o + (wide ? 40 : 24), link);
    w32(o + (wide ? 44 : 28), info); word(o + (wide ? 56 : 36), entrySize); return s;
  };
  section(1, 3, 256, strSize, { link: 0 }); section(2, 11, 512, stride * 4, { entrySize: stride });
  section(4, 0x6fffffff, 1024, 8, { link: 2 }); section(5, 0x6ffffffd, 1088, 28, { info: 1 });
  section(6, 0x6ffffffe, 1152, 32, { info: 1 }); section(7, 1, 1280, 32, { flags: 6, link: 0 });
  section(8, 1, 1344, 32, { flags: 3, link: 0 }); section(9, 5, 1408, 28, { link: 2 });
  const sym = (i, name, type, shndx, value, size) => {
    const o = 512 + i * stride; w32(o, names[name]); b[o + (wide ? 4 : 12)] = 0x10 | type;
    w16(o + (wide ? 6 : 14), shndx); word(o + (wide ? 8 : 4), value); word(o + (wide ? 16 : 8), size);
  };
  sym(1, 'fn', 2, 7, base + 1280, 8); sym(2, 'data', 1, 8, base + 1344, 8); sym(3, 'api', 2, 0, 0, 0);
  [0, 2, 1, 3].forEach((v, i) => w16(1024 + i * 2, v));
  w16(1088, 1); w16(1092, 2); w16(1094, 1); w32(1096, elfHash('Q_DEF')); w32(1100, 20); w32(1108, names.Q_DEF);
  w16(1152, 1); w16(1154, 1); w32(1156, names['libc.so']); w32(1160, 16);
  w32(1168, elfHash('Q_API')); w16(1174, 3); w32(1176, names.Q_API);
  w32(1408, 1); w32(1412, 4); w32(1416, 1); [0, 2, 3, 0].forEach((v, i) => w32(1420 + i * 4, v));
  const tags = [[1, names['libc.so']], [14, names['libselinux.so']], [5, base + 256], [10, strSize], [6, base + 512], [11, stride],
    [0x6ffffff0, base + 1024], [0x6ffffffc, base + 1088], [0x6ffffffd, 1], [0x6ffffffe, base + 1152], [0x6fffffff, 1], [4, base + 1408], [0, 0]];
  const dynamicSize = tags.length * (wide ? 16 : 8); section(3, 6, 640, dynamicSize, { entrySize: wide ? 16 : 8 });
  tags.forEach(([tag, value], i) => { const o = 640 + i * (wide ? 16 : 8); word(o, tag); word(o + (wide ? 8 : 4), value); });
  const segment = (i, type, offset, size) => {
    const o = 64 + i * (wide ? 56 : 32); w32(o, type); word(o + (wide ? 8 : 4), offset); word(o + (wide ? 16 : 8), base + offset);
    word(o + (wide ? 32 : 16), size); word(o + (wide ? 40 : 20), size); w32(o + (wide ? 4 : 24), 7);
  };
  segment(0, 1, 0, b.length); segment(1, 2, 640, dynamicSize);
  return { bytes: b, w16, w32, word, wide, stride, sections, tags, names };
}

// Two independent record chains with three auxiliaries each. The interleaved
// first owner's chain crosses the other header and its auxiliary, without overlap.
function gnuVersionFixture(wide, layout = 'headers-first') {
  const f = elfFixture(wide), { bytes, w16, w32, word, names, stride } = f;
  const setSection = (index, patch) => {
    const section = Object.assign(f.sections[index], patch), at = 3000 + index * (wide ? 64 : 40);
    word(at + (wide ? 32 : 20), section.size); w32(at + (wide ? 44 : 28), section.info);
  };
  const roles = {
    definition: { section: 5, base: 1088, size: 64, headerSize: 20, auxSize: 8, countField: 6, auxField: 12, nextField: 16, auxNextField: 4,
      headers: layout === 'conventional' ? [0, 28] : [0, 20],
      auxiliaries: layout === 'conventional' ? [[20], [48, 56]] : layout === 'headers-first' ? [[40], [48, 56]] : [[56], [40, 48]] },
    need: { section: 6, base: 1152, size: layout === 'gapped' ? 84 : 80, headerSize: 16, auxSize: 16, countField: 2, auxField: 8, nextField: 12, auxNextField: 12,
      headers: layout === 'conventional' ? [0, 48] : layout === 'headers-first' ? [0, 16] : layout === 'gapped' ? [0, 36] : [0, 32],
      auxiliaries: layout === 'conventional' ? [[16, 32], [64]] : layout === 'headers-first' ? [[32, 48], [64]]
        : layout === 'gapped' ? [[20, 68], [52]] : [[16, 64], [48]] },
  };
  for (const [role, spec] of Object.entries(roles)) {
    const { base, size, headers, auxiliaries, countField, auxField, nextField, auxNextField } = spec;
    bytes.fill(0, base, base + size); setSection(spec.section, { size, info: 2 });
    headers.forEach((relative, i) => {
      const at = base + relative;
      w16(at, 1); w16(at + countField, auxiliaries[i].length);
      w32(at + auxField, auxiliaries[i][0] - relative); w32(at + nextField, i === 0 ? headers[1] : 0);
      if (role === 'need') w32(at + 4, names[i === 0 ? 'libc.so' : 'libdl.so']);
      else { w16(at + 2, i === 0 ? 1 : 0); w16(at + 4, i === 0 ? 1 : 2); w32(at + 8, elfHash(i === 0 ? 'libselinux.so' : 'Q_DEF')); }
      auxiliaries[i].forEach((auxiliary, j) => {
        const aux = base + auxiliary, name = role === 'need' ? i === 0 ? j === 0 ? 'Q_API' : 'Q_MORE' : 'Q_EXTRA'
          : i === 0 || j === 1 ? 'libselinux.so' : 'Q_DEF';
        if (role === 'need') { w32(aux, elfHash(name)); w16(aux + 4, i === 0 && j === 1 ? 2 : 0); w16(aux + 6, i === 0 ? 3 + j : 5); }
        w32(aux + (role === 'need' ? 8 : 0), names[name]);
        w32(aux + auxNextField, j === auxiliaries[i].length - 1 ? 0 : auxiliaries[i][j + 1] - auxiliary);
      });
    });
  }
  // Keep all three versioned imports observable, including the weak OBJECT request.
  const data = 512 + 2 * stride; bytes[data + (wide ? 4 : 12)] = 0x21;
  w16(data + (wide ? 6 : 14), 0); word(data + (wide ? 8 : 4), 0);
  const other = 512 + 4 * stride; w32(other, names.api_other); bytes[other + (wide ? 4 : 12)] = 0x12;
  setSection(2, { size: stride * 5 }); setSection(4, { size: 10 });
  [0, 2, 4, 3, 5].forEach((version, i) => w16(1024 + i * 2, version));
  setSection(9, { size: 32 }); w32(1412, 5); [0, 2, 3, 4, 0].forEach((next, i) => w32(1420 + i * 4, next));
  f.tags.splice(1, 0, [1, names['libdl.so']]);
  for (const tag of [0x6ffffffd, 0x6fffffff]) f.tags.find(([key]) => key === tag)[1] = 2;
  const dynamicSize = f.tags.length * (wide ? 16 : 8); setSection(3, { size: dynamicSize });
  f.tags.forEach(([tag, value], i) => { const at = 640 + i * (wide ? 16 : 8); word(at, tag); word(at + (wide ? 8 : 4), value); });
  const dynamicSegment = 64 + (wide ? 56 : 32);
  word(dynamicSegment + (wide ? 32 : 16), dynamicSize); word(dynamicSegment + (wide ? 40 : 20), dynamicSize);
  return { ...f, roles, setSection };
}

test('host boundary rejects local execution, aliases, different workspaces and repositories', () => {
  const workspace = process.cwd(), env = { RUNNER_OS: 'Linux', GITHUB_ACTIONS: 'true', RUNNER_ENVIRONMENT: 'github-hosted', GITHUB_REPOSITORY: SELECTED_REPOSITORY, GITHUB_WORKSPACE: workspace };
  assert.doesNotThrow(() => requireHosted(env, 'linux', 'x64', workspace, workspace));
  for (const bad of [{ ...env, GITHUB_REPOSITORY: 'fork/repo' }, { ...env, RUNNER_ENVIRONMENT: 'self-hosted' }, { ...env, GITHUB_WORKSPACE: `${workspace}/..` }, { ...env, GITHUB_WORKSPACE: undefined }]) assert.throws(() => requireHosted(bad, 'linux', 'x64', workspace, workspace), /selected GitHub-hosted/);
  assert.throws(() => requireHosted(env, 'android', 'x64', workspace, workspace), /selected GitHub-hosted/);
  assert.throws(() => requireHosted(env, 'linux', 'arm64', workspace, workspace), /selected GitHub-hosted/);
  assert.throws(() => requireHosted(env, 'linux', 'x64', workspace, LOCAL_TEMP), /selected GitHub-hosted/);
});

test('CLI never permits source preparation to open runtime inputs and rejects ambiguous paths/options', () => {
  assert.equal(parseOptions(['--out', '/example/fresh', '--prepare-only']).prepareOnly, true);
  assert.equal(parseOptions(['--out', '/example/fresh', '--runtime-root', '/example/runtime']).runtimeRoot, '/example/runtime');
  for (const args of [[], ['--out', 'relative'], ['--out', '/a/../b'], ['--out', '/a', '--out', '/b'], ['--out', '/a', '--other', '/b'], ['--out', '/a', '--prepare-only', '--runtime-root', '/b']]) assert.throws(() => parseOptions(args));
});

test('fresh output confinement rejects root aliases, symlink ancestors and pre-existing output', () => temporary(root => {
  const env = { RUNNER_TEMP: root }; assert.equal(confinedOutput(path.join(root, 'fresh'), env), path.join(root, 'fresh'));
  assert.throws(() => confinedOutput(path.join(root, 'fresh'), {}), /Absolute/);
  assert.throws(() => confinedOutput(root, env), /strictly inside/);
  assert.throws(() => confinedOutput(path.join(root, '..', 'escaped'), env), /strictly inside/);
  fs.mkdirSync(path.join(root, 'real')); fs.symlinkSync(path.join(root, 'real'), path.join(root, 'alias'));
  assert.throws(() => confinedOutput(path.join(root, 'alias', 'fresh'), env), /Symlink/);
  assert.throws(() => confinedOutput(path.join(root, 'fresh'), { RUNNER_TEMP: path.join(root, 'alias') }), /strictly inside|Symlink/);
  fs.mkdirSync(path.join(root, 'fresh')); assert.throws(() => confinedOutput(path.join(root, 'fresh'), env), /already exists/);
}));

test('bounded reads refuse hardlinks, directories, oversized files and any symlink component', () => temporary(root => {
  const file = path.join(root, 'file'); fs.writeFileSync(file, 'exact');
  assert.equal(readBounded(file, 5).toString(), 'exact'); assert.throws(() => readBounded(file, 4), /bounded/);
  fs.linkSync(file, path.join(root, 'hard')); assert.throws(() => readBounded(file, 5), /one link/);
  fs.unlinkSync(path.join(root, 'hard')); fs.symlinkSync(file, path.join(root, 'alias'));
  assert.throws(() => readBounded(path.join(root, 'alias'), 5), /Symlink/); assert.throws(() => readBounded(root, 100), /regular file/);
}));

test('writer prevents traversal, refuses aliases and remains exhausted after a caught limit failure', () => temporary(root => {
  const output = new Output(root, { bytes: 12, files: 10, fileBytes: 8 });
  output.write('one', '12345678'); assert.throws(() => output.write('two', '12345'), /limit exceeded/);
  assert.equal(fs.existsSync(path.join(root, 'two')), false); assert.throws(() => output.write('two', ''), /already exhausted/);
  assert.throws(() => output.filename('../escape'), /strictly inside/);
}));

test('writer replacement refuses foreign files, same-byte inode substitutes and changed owned content', () => {
  for (const substitute of ['foreign', 'same-bytes', 'changed-in-place']) temporary(root => {
    const output = new Output(root), file = path.join(root, 'report.json');
    if (substitute === 'foreign') fs.writeFileSync(file, 'foreign bytes');
    else {
      output.write('report.json', 'original');
      if (substitute === 'same-bytes') { fs.renameSync(file, path.join(root, 'original-held')); fs.writeFileSync(file, 'original'); }
      else fs.writeFileSync(file, 'mutated!');
    }
    const before = fs.readFileSync(file), stat = fs.statSync(file);
    assert.throws(() => output.write('report.json', 'replacement', { replace: true }), /foreign|substituted|Unowned/);
    assert.deepEqual(fs.readFileSync(file), before); assert.equal(fs.statSync(file).ino, stat.ino);
  });
});

test('output scan detects injected symlinks/hardlinks without following them', () => temporary(root => {
  const a = path.join(root, 'a'); fs.mkdirSync(a); const output = new Output(a);
  fs.symlinkSync(root, path.join(a, 'escape')); assert.throws(() => output.scan(), /[Ss]ymlink/);
  fs.unlinkSync(path.join(a, 'escape')); assert.throws(() => output.scan(), /already exhausted/);
  const b = path.join(root, 'b'); fs.mkdirSync(b); const second = new Output(b); fs.writeFileSync(path.join(root, 'outside'), 'content');
  fs.linkSync(path.join(root, 'outside'), path.join(b, 'alias')); assert.throws(() => second.scan(), /link/);
}));

test('compiler reservations cover object, depfile, link, map and probe destinations across both ABIs and variants', async () => temporary(async root => {
  const output = new Output(root), calls = [];
  const spawnSpy = (executable, args, options) => {
    calls.push({ executable, args, detached: options.detached });
    const paths = [];
    for (const flag of ['-o', '-MF']) { const i = args.indexOf(flag); if (i >= 0) paths.push(args[i + 1]); }
    for (const arg of args) if (arg.startsWith('-Wl,-Map=')) paths.push(arg.slice('-Wl,-Map='.length));
    for (const filename of paths) {
      assert.equal(fs.existsSync(filename), false); assert.equal(path.dirname(path.dirname(filename)), path.dirname(output.root));
      assert.equal(fs.statSync(path.dirname(filename)).mode & 0o777, 0o700);
      const reservation = [...output.reservations.values()].find(row => path.basename(filename).endsWith(`-${path.basename(row.path)}`));
      assert.ok(reservation); const stat = fs.lstatSync(reservation.path);
      assert.equal(stat.size, 0); assert.equal(stat.nlink, 1); assert.equal(stat.ino, reservation.ino);
      fs.writeFileSync(filename, `inert output ${path.basename(reservation.path)}`);
    }
    const child = new EventEmitter(); child.stdout = new EventEmitter(); child.stderr = new EventEmitter();
    queueMicrotask(() => { child.emit('exit', 0, null); child.emit('close', 0, null); }); return child;
  };
  for (const abi of ABIS) for (const variant of VARIANTS) {
    const object = output.filename(`objects/${abi.name}/${variant}/src/booleans.c.o`), dep = output.filename(`depfiles/${abi.name}/${variant}/src/booleans.c.d`);
    const run = await runCompiler(`/${abi.triple}-clang`, ['-c', '/source.c', '-o', object, '-MF', dep], output, `logs/${abi.name}/${variant}/object.txt`, [object, dep], spawnSpy);
    assert.equal(run.passed, true); assert.equal(fs.readFileSync(object, 'utf8'), `inert output ${path.basename(object)}`);
    assert.equal(fs.readFileSync(dep, 'utf8'), `inert output ${path.basename(dep)}`);
    const link = output.filename(`binaries/${abi.name}/${variant}/libselinux.so`), map = output.filename(`maps/${abi.name}/${variant}.map`);
    await runCompiler(`/${abi.triple}-clang`, ['-shared', '-o', link, `-Wl,-Map=${map}`], output, `logs/${abi.name}/${variant}/link.txt`, [link, map], spawnSpy);
    assert.equal(fs.readFileSync(link, 'utf8'), `inert output ${path.basename(link)}`);
    assert.equal(fs.readFileSync(map, 'utf8'), `inert output ${path.basename(map)}`);
    const probe = output.filename(`probe-depfiles/${abi.name}-${variant}-q-init.d`);
    await runCompiler(`/${abi.triple}-clang++`, ['-fsyntax-only', '-MF', probe], output, `logs/${abi.name}/${variant}/probe.txt`, [probe], spawnSpy);
    assert.equal(fs.readFileSync(probe, 'utf8'), `inert output ${path.basename(probe)}`);
    for (const filename of [object, dep, link, map, probe]) assert.equal(fs.lstatSync(filename).nlink, 1);
  }
  assert.equal(calls.length, ABIS.length * VARIANTS.length * 3); assert.equal(output.failed, false);
}));

test('foreign compiler destinations are rejected before any inert subprocess for every output class, ABI and variant', async () => {
  const classes = ['object', 'depfile', 'link', 'map', 'probe-depfile'];
  for (const abi of ABIS) for (const variant of VARIANTS) for (const kind of classes) await temporary(async root => {
    const output = new Output(root); let called = false;
    const filename = output.filename(`${kind}/${abi.name}/${variant}/foreign.out`); output.mkdir(path.relative(root, path.dirname(filename))); fs.writeFileSync(filename, 'FOREIGN BYTES');
    const before = fs.lstatSync(filename);
    const spawnSpy = () => { called = true; throw new Error('subprocess must not run'); };
    await assert.rejects(runCompiler(`/${abi.triple}-clang`, ['-o', filename], output, `logs/${kind}.txt`, [filename], spawnSpy), /foreign\/pre-existing/);
    assert.equal(called, false); assert.equal(fs.readFileSync(filename, 'utf8'), 'FOREIGN BYTES'); assert.equal(fs.lstatSync(filename).ino, before.ino);
  });
});

test('real compileVariant refuses its pre-existing object and depfile before the runCompiler process seam', async () => {
  const member = pins.androidBpSources[0];
  for (const abi of ABIS) for (const variant of VARIANTS) for (const kind of ['object', 'depfile']) for (const layout of ['owned-directory', 'independent-counterexample']) await temporary(async root => {
    const output = new Output(root), directory = kind === 'object' ? 'objects' : 'depfiles';
    const filename = output.filename(`${directory}/${abi.name}/${variant}/${member}.${kind === 'object' ? 'o' : 'd'}`);
    if (layout === 'owned-directory') output.mkdir(path.relative(root, path.dirname(filename)));
    else fs.mkdirSync(path.dirname(filename), { recursive: true });
    fs.writeFileSync(filename, 'FOREIGN COMPILE OUTPUT'); const before = fs.lstatSync(filename);
    let processCalls = 0;
    const inertRunner = (...args) => runCompiler(...args, () => { processCalls++; throw new Error('must not spawn'); });
    const roots = Object.fromEntries(Object.keys(pins.providers).map(key => [key, path.join(root, 'sources', key)]));
    await assert.rejects(compileVariant({ roots }, abi, variant, { targets: { [abi.key]: { compiler: `/${abi.triple}-clang` } } }, {}, new Integrity(), output, inertRunner), layout === 'owned-directory' ? /foreign\/pre-existing/ : /Unreserved output directory/);
    assert.equal(processCalls, 0); assert.equal(fs.readFileSync(filename, 'utf8'), 'FOREIGN COMPILE OUTPUT'); assert.equal(fs.lstatSync(filename).ino, before.ino);
    if (kind === 'depfile') assert.equal(fs.existsSync(output.filename(`objects/${abi.name}/${variant}/${member}.o`)), false);
  });
});

test('a foreign second link destination prevents reservation and subprocess effects on the first', async () => {
  for (const abi of ABIS) for (const variant of VARIANTS) await temporary(async root => {
    const output = new Output(root), link = output.filename(`binaries/${abi.name}/${variant}/libselinux.so`), map = output.filename(`maps/${abi.name}/${variant}.map`);
    output.mkdir(path.relative(root, path.dirname(map))); fs.writeFileSync(map, 'FOREIGN MAP'); let called = false;
    const spy = () => { called = true; throw new Error('must not spawn'); };
    await assert.rejects(runCompiler(`/${abi.triple}-clang`, ['-o', link, `-Wl,-Map=${map}`], output, `logs/${abi.name}/${variant}/link.txt`, [link, map], spy), /foreign\/pre-existing/);
    assert.equal(called, false); assert.equal(fs.existsSync(link), false); assert.equal(fs.readFileSync(map, 'utf8'), 'FOREIGN MAP');
  });
});

test('production compileVariant reaches its real link reservation boundary after all 44 inert JS compile attempts', async () => {
  for (const abi of ABIS) for (const variant of VARIANTS) for (const foreignKind of ['link', 'map']) await temporary(async root => {
    const out = path.join(root, 'output'); fs.mkdirSync(out); const output = new Output(out), integrity = new Integrity();
    const sourceRoot = path.join(root, 'source-fixtures'), ndkRoot = path.join(root, 'ndk-fixture');
    const roots = Object.fromEntries(Object.keys(pins.providers).map(key => [key, path.join(sourceRoot, key)]));
    const fixtureFile = filename => { fs.mkdirSync(path.dirname(filename), { recursive: true }); fs.writeFileSync(filename, 'inert JavaScript orchestration fixture; never compiled\n'); return filename; };
    const files = pins.androidBpSources.map(member => {
      const filename = fixtureFile(path.join(roots.selinuxQ, 'libselinux', member)), bytes = fs.readFileSync(filename);
      return { path: filename, bytes: bytes.length, sha256: sha256(bytes) };
    });
    const ndkHeader = fixtureFile(path.join(ndkRoot, 'header.h'));
    const config = { roots, sourceRoot, manifest: { files }, variants: { [variant]: {
      'q-platform': path.join(roots.selinuxQ, 'libselinux/src/android/android_platform.c'),
      'q-services': path.join(roots.selinuxQ, 'libselinux/src/android/android.c'),
    } } };
    const foreign = output.filename(foreignKind === 'link' ? `binaries/${abi.name}/${variant}/libselinux.so` : `maps/${abi.name}/${variant}.map`);
    output.mkdir(path.relative(out, path.dirname(foreign))); fs.writeFileSync(foreign, 'FOREIGN LINK DESTINATION'); const before = fs.lstatSync(foreign);
    let calls = 0, linkCalls = 0;
    const spy = (compiler, args) => {
      if (!args.includes('-c')) { linkCalls++; throw new Error('foreign link destination must prevent the subprocess'); }
      calls++; const object = args[args.indexOf('-o') + 1], depfile = args[args.indexOf('-MF') + 1], source = args[args.indexOf('-c') + 1];
      const dependencyTarget = args[args.indexOf('-MT') + 1];
      assert.notEqual(object, dependencyTarget); assert.ok(dependencyTarget.startsWith(out + path.sep));
      fs.writeFileSync(object, 'inert object bytes'); fs.writeFileSync(depfile, `${dependencyTarget}: ${source} ${ndkHeader}\n`);
      const child = new EventEmitter(); child.stdout = new EventEmitter(); child.stderr = new EventEmitter();
      queueMicrotask(() => child.emit('close', 0, null)); return child;
    };
    const inertRunner = (...args) => runCompiler(...args, spy);
    const donor = { providers: pins.donorProviders[abi.key]['libselinux.so'].needed.map(soname => ({ soname, abi: abi.key, path: `/inert-donor/${soname}`, sha256: '1'.repeat(64) })) };
    const ndk = { root: ndkRoot, targets: { [abi.key]: { compiler: `/${abi.triple}-clang`, builtins: '/inert-ndk/builtins.a' } } };
    await assert.rejects(compileVariant(config, abi, variant, ndk, donor, integrity, output, inertRunner), /foreign\/pre-existing/);
    assert.equal(calls, 44); assert.equal(linkCalls, 0); assert.equal(fs.lstatSync(foreign).ino, before.ino);
    assert.equal(fs.readFileSync(foreign, 'utf8'), 'FOREIGN LINK DESTINATION'); assert.equal(integrity.check().unchanged, true);
  });
});

test('real init/header probe refuses a foreign depfile before inert subprocess invocation', async () => {
  for (const abi of ABIS) for (const variant of VARIANTS) await temporary(async root => {
    const output = new Output(root), dep = output.filename(`probe-depfiles/${abi.name}-${variant}-q-init.d`);
    output.mkdir('probe-depfiles'); fs.writeFileSync(dep, 'FOREIGN PROBE OUTPUT'); let called = 0;
    const inertRunner = (...args) => runCompiler(...args, () => { called++; throw new Error('must not spawn'); });
    const config = { roots: Object.fromEntries(Object.keys(pins.providers).map(key => [key, path.join(root, key)])), variants: { [variant]: { 'q-init': '/source/init.cpp', 'q-property-service': '/source/property.cpp' } } };
    await assert.rejects(syntaxProbes(config, abi, variant, { targets: { [abi.key]: { cpp: `/${abi.triple}-clang++` } } }, new Integrity(), output, inertRunner), /foreign\/pre-existing/);
    assert.equal(called, 0); assert.equal(fs.readFileSync(dep, 'utf8'), 'FOREIGN PROBE OUTPUT');
  });
});

test('compiler output flags cannot omit reservations, duplicate a destination or reserve an unrelated file', async () => {
  for (const mismatch of ['omitted', 'extra', 'duplicate', 'wrong-map']) await temporary(async root => {
    const output = new Output(root), file = output.filename('object'), map = output.filename('map'); let called = false;
    const args = ['-o', file], destinations = mismatch === 'omitted' ? [] : mismatch === 'extra' ? [file, map] : [file];
    if (mismatch === 'duplicate') args.push('-MF', file);
    if (mismatch === 'wrong-map') args.push(`-Wl,-Map=${map}`);
    await assert.rejects(runCompiler(`/${ABIS[0].triple}-clang`, args, output, 'log', destinations, () => { called = true; }), /exactly match exclusive reservations/);
    assert.equal(called, false); assert.equal(fs.existsSync(file), false); assert.equal(fs.existsSync(map), false);
  });
});

test('substituted or linked compiler outputs are rejected after close with foreign bytes and identities preserved', async () => {
  for (const substitution of ['same-bytes-new-inode', 'hardlink', 'parent']) await temporary(async root => {
    const parent = path.join(root, 'parent'), out = path.join(parent, 'output'); fs.mkdirSync(out, { recursive: true });
    const output = new Output(out), filename = output.filename('object'); let foreignInode, foreignBytes;
    const spy = () => {
      if (substitution === 'parent') {
        fs.renameSync(parent, `${parent}-held`); fs.mkdirSync(parent); fs.renameSync(path.join(`${parent}-held`, 'output'), out);
        fs.writeFileSync(filename, 'FOREIGN AFTER PARENT');
      } else {
        if (substitution === 'same-bytes-new-inode') fs.writeFileSync(filename, 'inert compiled bytes');
        fs.renameSync(filename, path.join(root, 'held-reservation'));
        fs.writeFileSync(filename, substitution === 'same-bytes-new-inode' ? 'inert compiled bytes' : 'FOREIGN');
        if (substitution === 'hardlink') fs.linkSync(filename, path.join(root, 'alias'));
      }
      foreignInode = fs.lstatSync(filename).ino; foreignBytes = fs.readFileSync(filename);
      const child = new EventEmitter(); child.stdout = new EventEmitter(); child.stderr = new EventEmitter();
      queueMicrotask(() => child.emit('close', 0, null)); return child;
    };
    await assert.rejects(runCompiler(`/${ABIS[0].triple}-clang`, ['-o', filename], output, 'log', [filename], spy), /ownership changed|one link|directory was substituted/);
    assert.equal(fs.lstatSync(filename).ino, foreignInode); assert.deepEqual(fs.readFileSync(filename), foreignBytes);
    assert.equal(output.failed, true); assert.throws(() => output.scan(), /already exhausted/);
  });
});

test('failed inert compiler attempts retain reserved partial artifacts and diagnostics under the same ownership', async () => temporary(async root => {
  const output = new Output(root), object = output.filename('object'), depfile = output.filename('object.d'); const identities = [];
  const spy = (compiler, args) => {
    for (const [filename, flag] of [[object, '-o'], [depfile, '-MF']]) {
      identities.push(fs.lstatSync(filename).ino); fs.writeFileSync(args[args.indexOf(flag) + 1], `partial ${path.basename(filename)}`);
    }
    const child = new EventEmitter(); child.stdout = new EventEmitter(); child.stderr = new EventEmitter();
    queueMicrotask(() => { child.stderr.emit('data', Buffer.from('inert failure diagnostic\n')); child.emit('close', 1, null); }); return child;
  };
  const result = await runCompiler(`/${ABIS[0].triple}-clang`, ['-o', object, '-MF', depfile], output, 'failed.txt', [object, depfile], spy);
  assert.equal(result.passed, false); assert.equal(result.exit, 1); assert.equal(output.reservations.size, 0);
  for (const [index, filename] of [object, depfile].entries()) { assert.equal(fs.lstatSync(filename).ino, identities[index]); assert.equal(output.owned.get(filename).sha256, sha256(fs.readFileSync(filename))); }
  assert.equal(fs.readFileSync(output.filename('failed.txt'), 'utf8'), 'inert failure diagnostic\n'); assert.doesNotThrow(() => output.scan());
}));

test('private compiler rename writes commit exact bytes through unchanged final reservation inodes', async () => temporary(async root => {
  const output = new Output(root), object = output.filename('object.o'), depfile = output.filename('object.d');
  const ids = new Map(), held = []; let stagedDirectory;
  const result = await runStagedCommand(output, [object, depfile], targets => {
    stagedDirectory = path.dirname(targets[0].path);
    assert.notEqual(stagedDirectory, root); assert.equal(path.dirname(stagedDirectory), path.dirname(root));
    for (const target of targets) {
      ids.set(target.finalPath, fs.lstatSync(target.finalPath).ino);
      const matching = fs.readdirSync('/proc/self/fd').map(Number).filter(fd => {
        try { const stat = fs.fstatSync(fd); return stat.ino === ids.get(target.finalPath) && stat.dev === fs.statSync(target.finalPath).dev; }
        catch (error) { if (error.code === 'EBADF') return false; throw error; }
      });
      assert.equal(matching.length, 1, 'final reservation descriptor remains open while the compiler runs'); held.push(matching[0]);
      assert.equal(fs.existsSync(target.path), false);
      // Model a compiler's create-temporary-and-rename write, not an output inode exception.
      const temporary = target.path + '.tmp'; fs.writeFileSync(temporary, `measured:${path.basename(target.finalPath)}`);
      fs.renameSync(temporary, target.path);
    }
    return { status: 0, signal: null, error: null };
  });
  assert.equal(result.outputStaging.finalReservationInodesPreserved, true); assert.equal(result.outputStaging.cleaned, true);
  assert.equal(result.outputStaging.finalReservationDescriptorsRetained, true);
  for (const fd of held) assert.throws(() => fs.fstatSync(fd), { code: 'EBADF' });
  assert.equal(fs.existsSync(stagedDirectory), false);
  for (const filename of [object, depfile]) {
    assert.equal(fs.lstatSync(filename).ino, ids.get(filename)); assert.equal(fs.lstatSync(filename).nlink, 1);
    assert.equal(fs.readFileSync(filename, 'utf8'), `measured:${path.basename(filename)}`);
    assert.equal(output.owned.get(filename).reserved, false);
  }
  assert.equal(output.reservations.size, 0); assert.doesNotThrow(() => output.scan());
}));

test('compiler staging preserves final depfile targets and records actual versus requested output arguments', async () => temporary(async root => {
  const output = new Output(root), object = output.filename('result.o'), depfile = output.filename('result.d');
  const requested = ['-MD', '-MF', depfile, '-MT', object, '-c', '/verified/source.c', '-o', object];
  let directory;
  const spy = (compiler, args) => {
    const objectPath = args[args.indexOf('-o') + 1], depfilePath = args[args.indexOf('-MF') + 1];
    directory = path.dirname(objectPath); assert.equal(path.dirname(depfilePath), directory);
    assert.equal(args[args.indexOf('-MT') + 1], object);
    fs.writeFileSync(objectPath, 'measured object'); fs.writeFileSync(depfilePath, `${object}: /verified/source.c /verified/header.h\n`);
    const child = new EventEmitter(); child.stdout = new EventEmitter(); child.stderr = new EventEmitter();
    queueMicrotask(() => child.emit('close', 0, null)); return child;
  };
  const result = await runCompiler(`/${ABIS[0].triple}-clang`, requested, output, 'logs/compile.txt', [object, depfile], spy);
  assert.equal(result.passed, true); assert.deepEqual(requested, ['-MD', '-MF', depfile, '-MT', object, '-c', '/verified/source.c', '-o', object]);
  assert.deepEqual(result.requestedArgs, ['--no-default-config', ...requested]);
  assert.notEqual(result.args[result.args.indexOf('-o') + 1], object);
  assert.deepEqual(parseDepfile(fs.readFileSync(depfile, 'utf8'), object), ['/verified/source.c', '/verified/header.h']);
  assert.equal(fs.existsSync(directory), false); assert.equal(result.outputOwnershipValidated, true);
}));

test('staged compiler rejects aliased, unexpected or oversized sources before writing any final bytes', async () => {
  for (const kind of ['symlink', 'hardlink', 'extra-file', 'oversized', 'missing-success', 'remaining-budget']) await temporary(async root => {
    const out = path.join(root, 'output'); fs.mkdirSync(out);
    const output = new Output(out, { bytes: 1024, files: 100, fileBytes: 64 }), first = output.filename('first.o'), second = output.filename('second.d');
    if (kind === 'remaining-budget') for (let i = 0; i < 15; i++) output.write(`existing-${i}`, Buffer.alloc(64));
    let stage;
    await assert.rejects(runStagedCommand(output, [first, second], targets => {
      stage = path.dirname(targets[0].path); fs.writeFileSync(targets[0].path, 'valid first output');
      const bad = targets[1].path;
      if (kind === 'symlink') fs.symlinkSync(targets[0].path, bad);
      else if (kind === 'hardlink') fs.linkSync(targets[0].path, bad);
      else if (kind === 'oversized') fs.writeFileSync(bad, Buffer.alloc(65));
      else if (kind === 'remaining-budget') fs.writeFileSync(bad, Buffer.alloc(60));
      else if (kind === 'extra-file') { fs.writeFileSync(bad, 'valid'); fs.writeFileSync(path.join(stage, 'unexpected'), 'FOREIGN'); }
      return { status: 0, signal: null, error: null };
    }), /Symlink|one link|Unexpected|byte limit|omitted/);
    assert.equal(fs.readFileSync(first).length, 0); assert.equal(fs.readFileSync(second).length, 0);
    assert.equal(output.failed, true); assert.equal(fs.existsSync(stage), true);
    // Each staged directory was created by this test and is removed by its owner.
    fs.rmSync(stage, { recursive: true });
  });
});

test('failed staged compiler retains bounded partial bytes without inventing successful output', async () => temporary(async root => {
  const output = new Output(root), first = output.filename('first.o'), second = output.filename('second.d');
  const result = await runStagedCommand(output, [first, second], targets => {
    fs.writeFileSync(targets[0].path, 'partial'); return { status: 1, signal: null, error: null };
  });
  assert.equal(result.status, 1); assert.equal(result.outputStaging.absentOutputs, 1);
  assert.equal(fs.readFileSync(first, 'utf8'), 'partial'); assert.equal(fs.readFileSync(second).length, 0);
  assert.doesNotThrow(() => output.scan());
}));

test('final output inode substitution remains fatal when compiler uses a private staging directory', async () => temporary(async root => {
  const out = path.join(root, 'output'); fs.mkdirSync(out); const output = new Output(out), filename = output.filename('object.o');
  let stage, foreign;
  await assert.rejects(runStagedCommand(output, [filename], targets => {
    stage = path.dirname(targets[0].path); fs.writeFileSync(targets[0].path, 'valid compiled bytes');
    fs.renameSync(filename, path.join(root, 'held-reservation')); fs.writeFileSync(filename, 'FOREIGN'); foreign = fs.lstatSync(filename).ino;
    return { status: 0, signal: null, error: null };
  }), /ownership changed/);
  assert.equal(fs.lstatSync(filename).ino, foreign); assert.equal(fs.readFileSync(filename, 'utf8'), 'FOREIGN');
  assert.equal(output.failed, true); fs.rmSync(stage, { recursive: true });
}));

test('diagnostic checkpoint persists native progress with every validation and readiness gate false', () => temporary(root => {
  const diagnostics = new DiagnosticOutput(root), output = new Output(root);
  const report = { schema: 2, status: 'complete-pinned-q-source-prepared-native-work-not-executed',
    nativeBuildExecuted: false, libraryBuiltBothAbis: true, dynamicAbiChecksPassedBothAbis: true, readyToPackage: true };
  checkpointNativeBuild(report, diagnostics);
  const saved = JSON.parse(fs.readFileSync(path.join(root, 'selinux-q-platform-build.json')));
  assert.equal(saved.status, 'native-build-in-progress'); assert.equal(saved.nativeBuildExecuted, true);
  assert.equal(saved.completionState, 'incomplete-unsealed');
  for (const gate of [...Object.keys(closedGates()), 'libraryBuiltBothAbis', 'dynamicAbiChecksPassedBothAbis']) assert.equal(saved[gate], false, gate);
  assert.equal(output.failed, false); assert.equal(output.owned.has(path.join(root, 'selinux-q-platform-build.json')), false);
  assert.equal(fs.existsSync(path.join(root, 'completion.json')), false);
}));

test('diagnostic failure persists bounded child exit and stderr before simultaneous ownership rejection', async () => {
  for (const childFacts of [{ exit: 1, signal: null, error: null }, { exit: null, signal: 'SIGTERM', error: null },
    { exit: null, signal: null, error: 'EINERTSPAWN' }, { exit: 0, signal: null, error: null }]) await temporary(async root => {
    const diagnostics = new DiagnosticOutput(root), output = new Output(root), integrity = new Integrity();
    const report = { schema: 2, ...closedGates(), historical: { neverallowStatementsInStock: 5350, neverallowConflictChecks: 16, conflictingCandidateAllows: 8, unresolved: true },
      donor: { 'ELF64-machine183': { closurePassed: false, closureGapCount: 16 }, 'ELF32-machine40': { closurePassed: false, closureGapCount: 57 } } };
    checkpointNativeBuild(report, diagnostics);
    // One case drifts; invalid native output must still retain the final input check.
    const input = path.join(root, 'input'); fs.writeFileSync(input, 'verified input'); integrity.add(input, 64);
    if (childFacts.signal) fs.writeFileSync(input, 'drifted input');
    const object = output.filename('objects/arm64-v8a/original/booleans.c.o'); let foreignIdentity, failure;
    const spy = () => {
      fs.renameSync(object, path.join(root, 'held-reservation'));
      fs.writeFileSync(object, 'FOREIGN OUTPUT; PRESERVE'); foreignIdentity = fs.lstatSync(object);
      const child = new EventEmitter(); child.stdout = new EventEmitter(); child.stderr = new EventEmitter();
      queueMicrotask(() => {
        child.stdout.emit('data', Buffer.from('inert stdout; separate from stderr\n'));
        child.stderr.emit('data', Buffer.from('inert compiler diagnostic\n' + 'e'.repeat(96 * 1024)));
        if (childFacts.error) child.emit('error', Object.assign(new Error('synthetic spawn error'), { code: childFacts.error }));
        child.emit('close', childFacts.exit, childFacts.signal);
      });
      return child;
    };
    try { await runCompiler(`/${ABIS[0].triple}-clang`, ['-o', object], output, 'logs/child.txt', [object], spy); }
    catch (error) { failure = error; }
    assert.ok(failure); assert.match(failure.message, /ownership changed/); assert.equal(output.failed, true);
    assert.equal(failure.commandResult.status, childFacts.exit); assert.equal(failure.commandResult.signal, childFacts.signal);
    assert.equal(failure.compilerResult.exit, childFacts.exit); assert.equal(failure.compilerResult.signal, childFacts.signal);
    assert.equal(failure.compilerResult.error, childFacts.error); assert.equal(failure.compilerResult.passed, false);
    assert.equal(failure.compilerResult.outputOwnershipValidated, false); assert.equal(failure.compilerResult.logPersisted, false);
    const returned = finalizeBuildReport(output, diagnostics, integrity, report, failure);
    assert.equal(returned, failure); assert.equal(diagnostics.failed, false);
    const saved = JSON.parse(fs.readFileSync(path.join(root, 'selinux-q-platform-build.json'))), command = saved.failure.command;
    assert.equal(saved.status, 'blocked-output-invalid-incomplete'); assert.equal(saved.completionState, 'incomplete-unsealed');
    assert.equal(saved.outputTreeValidated, false); assert.match(saved.error, /ownership changed/);
    assert.equal(command.exit, childFacts.exit); assert.equal(command.signal, childFacts.signal); assert.equal(command.error, childFacts.error);
    assert.equal(command.passed, false); assert.equal(command.outputOwnershipValidated, false);
    assert.equal(command.stdout, 'inert stdout; separate from stderr\n'); assert.equal(command.stdoutTruncated, false);
    assert.match(command.stderr, /^inert compiler diagnostic\n/); assert.equal(Buffer.byteLength(command.stderr), 64 * 1024);
    assert.equal(command.stderrTruncated, true); assert.ok(command.stderrBytes > 64 * 1024);
    assert.equal(command.stdout.includes('inert compiler diagnostic'), false); assert.equal(command.stderr.includes('inert stdout'), false);
    assert.equal(saved.nativeBuildExecuted, true);
    for (const gate of [...Object.keys(closedGates()), 'libraryBuiltBothAbis', 'dynamicAbiChecksPassedBothAbis']) assert.equal(saved[gate], false, gate);
    assert.deepEqual(saved.donor, report.donor); assert.equal(saved.historical.unresolved, true);
    const finalIntegrity = JSON.parse(fs.readFileSync(path.join(root, 'input-integrity.json')));
    assert.equal(finalIntegrity.checked, 1); assert.equal(finalIntegrity.unchanged, !childFacts.signal);
    assert.equal(saved.inputIntegrity.unchanged, finalIntegrity.unchanged);
    assert.match(fs.readFileSync(path.join(root, 'error.txt'), 'utf8'), /ownership changed/);
    assert.match(fs.readFileSync(path.join(root, 'summary.md'), 'utf8'), /Status: blocked-output-invalid-incomplete\./);
    assert.match(fs.readFileSync(path.join(root, 'summary.md'), 'utf8'), /Completion: incomplete-unsealed/);
    for (const member of ['completion.json', 'output-manifest.json', 'logs/child.txt']) assert.equal(fs.existsSync(path.join(root, member)), false, member);
    assert.throws(() => verifySealedOutput(root), /ENOENT/); assert.throws(() => sealOutput(output, {}), /already exhausted/);
    assert.equal(output.failed, true); assert.equal(output.reservations.get(object).committed, false);
    assert.equal(output.owned.get(object).reserved, true); assert.notEqual(output.owned.get(object).ino, foreignIdentity.ino);
    assert.equal(fs.lstatSync(object).ino, foreignIdentity.ino); assert.equal(fs.lstatSync(object).dev, foreignIdentity.dev);
    assert.equal(fs.readFileSync(object, 'utf8'), 'FOREIGN OUTPUT; PRESERVE');
  });
});

test('diagnostic command seam retains an invocation exception alongside fatal ownership finalization', async () => temporary(async root => {
  const diagnostics = new DiagnosticOutput(root), output = new Output(root), object = output.filename('object');
  const invokeError = new Error('synthetic invocation exception'); let failure;
  try {
    await runReservedCommand(output, [object], () => {
      fs.renameSync(object, path.join(root, 'held-reservation')); fs.writeFileSync(object, 'FOREIGN'); throw invokeError;
    });
  } catch (error) { failure = error; }
  assert.match(failure.message, /ownership changed/); assert.equal(failure.invocationError, invokeError);
  assert.equal(failure.commandResult, undefined); assert.equal(output.failed, true);
  const report = { schema: 2, nativeBuildExecuted: true, libraryBuiltBothAbis: true, dynamicAbiChecksPassedBothAbis: true,
    ...Object.fromEntries(Object.keys(closedGates()).map(gate => [gate, true])) };
  assert.equal(finalizeBuildReport(output, diagnostics, new Integrity(), report, failure), failure);
  const saved = JSON.parse(fs.readFileSync(path.join(root, 'selinux-q-platform-build.json')));
  assert.equal(saved.failure.invocationError, invokeError.message); assert.equal(saved.status, 'blocked-output-invalid-incomplete');
  for (const gate of [...Object.keys(closedGates()), 'libraryBuiltBothAbis', 'dynamicAbiChecksPassedBothAbis']) assert.equal(saved[gate], false, gate);
  assert.equal(fs.existsSync(path.join(root, 'completion.json')), false); assert.equal(fs.readFileSync(object, 'utf8'), 'FOREIGN');
}));

test('diagnostic command seam retains invocation failures after validating partial or absent reservations', async () => {
  for (const reserve of [true, false]) await temporary(async root => {
    const output = new Output(root), object = output.filename('object'), primary = new Error('synthetic invocation exception');
    await assert.rejects(runReservedCommand(output, reserve ? [object] : [], () => {
      if (reserve) fs.writeFileSync(object, 'owned partial output');
      throw primary;
    }), error => error === primary);
    assert.equal(output.failed, false); assert.equal(output.reservations.size, 0); assert.doesNotThrow(() => output.scan());
    if (reserve) { assert.equal(fs.readFileSync(object, 'utf8'), 'owned partial output'); assert.equal(output.owned.get(object).reserved, false); }
  });
});

test('diagnostic child facts survive a post-command scan failure without reserved destinations', async () => temporary(async root => {
  const diagnostics = new DiagnosticOutput(root), output = new Output(root), report = { schema: 2, nativeBuildExecuted: false, ...closedGates() };
  const spy = () => {
    fs.mkdirSync(path.join(root, 'unreserved-child-directory'));
    const child = new EventEmitter(); child.stdout = new EventEmitter(); child.stderr = new EventEmitter();
    queueMicrotask(() => { child.stderr.emit('data', Buffer.from('inert builtins query failure\n')); child.emit('close', 2, null); });
    return child;
  };
  let failure;
  try { await runCompiler(`/${ABIS[0].triple}-clang`, ['-print-libgcc-file-name'], output, 'logs/builtins.txt', [], spy); }
  catch (error) { failure = error; }
  assert.match(failure.message, /Unreserved output directory/); assert.equal(failure.compilerResult.exit, 2);
  assert.equal(finalizeBuildReport(output, diagnostics, new Integrity(), report, failure), failure);
  const saved = JSON.parse(fs.readFileSync(path.join(root, 'selinux-q-platform-build.json')));
  assert.equal(saved.failure.command.exit, 2); assert.equal(saved.failure.command.stderr, 'inert builtins query failure\n');
  assert.equal(saved.failure.command.passed, false); assert.equal(saved.nativeBuildExecuted, false);
  assert.equal(saved.completionState, 'incomplete-unsealed'); assert.equal(fs.existsSync(path.join(root, 'completion.json')), false);
}));

test('diagnostic child output bounds and missing-header summaries survive simultaneous ownership failure', async () => temporary(async root => {
  const diagnostics = new DiagnosticOutput(root), output = new Output(root), object = output.filename('object');
  const report = { schema: 2, ...closedGates() }; checkpointNativeBuild(report, diagnostics);
  const spy = () => {
    fs.renameSync(object, path.join(root, 'held-reservation')); fs.writeFileSync(object, 'FOREIGN');
    const child = new EventEmitter(); child.stdout = new EventEmitter(); child.stderr = new EventEmitter();
    queueMicrotask(() => {
      child.stderr.emit('data', Buffer.from(Array.from({ length: 40 }, (_, i) => `fatal error: '${i}-${'h'.repeat(600)}' file not found\n`).join('')));
      child.stdout.emit('data', Buffer.alloc(2 * 1024 * 1024 + 1, 0xff));
      child.emit('close', null, 'SIGKILL');
    });
    return child;
  };
  let failure;
  try { await runCompiler(`/${ABIS[0].triple}-clang`, ['-o', object], output, 'logs/child.txt', [object], spy); }
  catch (error) { failure = error; }
  assert.match(failure.message, /ownership changed/); assert.equal(failure.commandResult.text.length, 2 * 1024 * 1024);
  assert.equal(finalizeBuildReport(output, diagnostics, new Integrity(), report, failure), failure);
  const bytes = fs.readFileSync(path.join(root, 'selinux-q-platform-build.json')), saved = JSON.parse(bytes), command = saved.failure.command;
  assert.ok(bytes.length < 1024 * 1024); assert.equal(command.exit, null); assert.equal(command.signal, 'SIGKILL');
  assert.equal(command.error, 'COMPILER_OUTPUT_LIMIT'); assert.equal(command.passed, false);
  assert.equal(command.stdout.length, 64 * 1024); assert.equal(command.stdoutBytes, 2 * 1024 * 1024 + 1);
  assert.equal(command.stdoutTruncated, true); assert.equal(command.stderrTruncated, false);
  assert.equal(command.missingHeaders.length, 32); assert.ok(command.missingHeaders.every(header => header.length === 512));
  assert.equal(command.missingHeadersTruncated, true); assert.equal(fs.existsSync(path.join(root, 'completion.json')), false);
  assert.equal(fs.readFileSync(object, 'utf8'), 'FOREIGN'); assert.equal(output.failed, true);
}));

test('diagnostic writers refuse foreign, substituted, linked or mutated report files without adopting them', () => {
  for (const member of ['selinux-q-platform-build.json', 'input-integrity.json', 'summary.md', 'error.txt']) {
    for (const substitution of ['foreign', 'same-bytes-new-inode', 'hardlink', 'symlink', 'changed-in-place']) temporary(root => {
      const diagnostics = new DiagnosticOutput(root), output = new Output(root), filename = path.join(root, member);
      if (substitution === 'foreign') output.write(member, 'FOREIGN');
      else {
        diagnostics.write(member, 'original report');
        if (substitution === 'same-bytes-new-inode' || substitution === 'symlink') {
          fs.renameSync(filename, path.join(root, 'held-report'));
          if (substitution === 'symlink') fs.symlinkSync(path.join(root, 'held-report'), filename);
          else fs.writeFileSync(filename, 'original report');
        } else if (substitution === 'hardlink') fs.linkSync(filename, path.join(root, 'alias'));
        else fs.writeFileSync(filename, 'changed report');
      }
      const before = fs.lstatSync(filename), bytes = fs.readFileSync(filename);
      assert.throws(() => diagnostics.write(member, 'replacement'), /EEXIST|substituted|one link|Symlink/);
      assert.equal(diagnostics.failed, true); assert.deepEqual(fs.readFileSync(filename), bytes);
      assert.equal(fs.lstatSync(filename).ino, before.ino); assert.equal(fs.lstatSync(filename).dev, before.dev);
      assert.throws(() => diagnostics.write('summary.md', 'cannot revive'), /already invalid/);
      if (substitution === 'foreign') assert.equal(diagnostics.owned.has(filename), false);
    });
  }
});

test('diagnostic writes reject ancestor replacement and sticky budget failure before effects', () => {
  temporary(root => {
    const parent = path.join(root, 'parent'), out = path.join(parent, 'output'); fs.mkdirSync(out, { recursive: true });
    const diagnostics = new DiagnosticOutput(out); diagnostics.write('selinux-q-platform-build.json', 'original');
    fs.renameSync(parent, `${parent}-held`); fs.mkdirSync(parent); fs.renameSync(path.join(`${parent}-held`, 'output'), out);
    assert.throws(() => diagnostics.write('selinux-q-platform-build.json', 'replacement'), /directory was substituted/);
    assert.equal(fs.readFileSync(path.join(out, 'selinux-q-platform-build.json'), 'utf8'), 'original');
    assert.equal(diagnostics.failed, true); assert.equal(fs.existsSync(path.join(out, 'summary.md')), false);
  });
  temporary(root => {
    const diagnostics = new DiagnosticOutput(root);
    assert.throws(() => diagnostics.write('summary.md', Buffer.alloc(4 * 1024 * 1024 + 1)), /limit exceeded/);
    assert.equal(fs.existsSync(path.join(root, 'summary.md')), false);
    assert.throws(() => diagnostics.write('summary.md', 'cannot revive'), /already invalid/);
  });
});

test('diagnostic finalization records an exhausted or invalid output with no prior exception and never seals it', () => {
  for (const invalid of ['budget', 'unreserved-directory', 'symlink', 'hardlink', 'owned-mutation']) temporary(root => {
    const diagnostics = new DiagnosticOutput(root), output = new Output(root, invalid === 'budget' ? { bytes: 1, files: 10, fileBytes: 1 } : undefined);
    const report = { schema: 2, ...closedGates() }; checkpointNativeBuild(report, diagnostics);
    if (invalid === 'budget') assert.throws(() => output.write('too-large', '12'), /limit exceeded/);
    else if (invalid === 'unreserved-directory') fs.mkdirSync(path.join(root, 'unreserved-directory'));
    else if (invalid === 'symlink') fs.symlinkSync(root, path.join(root, 'alias'));
    else if (invalid === 'hardlink') { fs.writeFileSync(path.join(root, 'file'), 'foreign'); fs.linkSync(path.join(root, 'file'), path.join(root, 'alias')); }
    else { output.write('owned', 'original'); fs.writeFileSync(path.join(root, 'owned'), 'changed!'); }
    const failure = finalizeBuildReport(output, diagnostics, new Integrity(), report);
    assert.ok(failure); assert.equal(output.failed, true); assert.equal(diagnostics.failed, false);
    const saved = JSON.parse(fs.readFileSync(path.join(root, 'selinux-q-platform-build.json')));
    assert.equal(saved.status, 'blocked-output-invalid-incomplete'); assert.equal(saved.completionState, 'incomplete-unsealed');
    assert.equal(saved.inputIntegrity.unchanged, true); assert.equal(saved.outputTreeValidated, false);
    for (const gate of [...Object.keys(closedGates()), 'libraryBuiltBothAbis', 'dynamicAbiChecksPassedBothAbis']) assert.equal(saved[gate], false, gate);
    for (const member of ['completion.json', 'output-manifest.json']) assert.equal(fs.existsSync(path.join(root, member)), false, member);
    assert.match(fs.readFileSync(path.join(root, 'summary.md'), 'utf8'), /incomplete-unsealed/);
  });
});

test('diagnostic finalization preserves the primary failure when its independent report guard rejects', () => {
  for (const invalidNative of [true, false]) for (const member of ['input-integrity.json', 'error.txt', 'selinux-q-platform-build.json', 'summary.md']) temporary(root => {
    const diagnostics = new DiagnosticOutput(root), output = new Output(root), report = { schema: 2, ...closedGates() };
    checkpointNativeBuild(report, diagnostics);
    const filename = path.join(root, member);
    if (member === 'selinux-q-platform-build.json') fs.renameSync(filename, path.join(root, 'held-checkpoint'));
    fs.writeFileSync(filename, 'FOREIGN REPORT; PRESERVE'); const before = fs.lstatSync(filename);
    const primary = new Error('synthetic primary failure'); output.failed = invalidNative;
    assert.equal(finalizeBuildReport(output, diagnostics, new Integrity(), report, primary), primary);
    assert.ok(primary.diagnosticError); assert.equal(diagnostics.failed, true);
    assert.equal(fs.readFileSync(filename, 'utf8'), 'FOREIGN REPORT; PRESERVE'); assert.equal(fs.lstatSync(filename).ino, before.ino);
    assert.equal(fs.existsSync(path.join(root, 'completion.json')), false); assert.equal(fs.existsSync(path.join(root, 'output-manifest.json')), false);
  });
});

test('diagnostic finalization seals a valid tree with matching report facts across preparation, blocked and build outcomes', () => {
  for (const outcome of ['preparation', 'source-failure', 'input-drift', 'build-blocked', 'diagnostic-build-complete']) temporary(root => {
    const diagnostics = new DiagnosticOutput(root), output = new Output(root), integrity = new Integrity();
    const report = { schema: 2, ...closedGates(), nativeBuildExecuted: false, libraryBuiltBothAbis: false, dynamicAbiChecksPassedBothAbis: false };
    diagnostics.write('selinux-q-platform-build.json', JSON.stringify(report));
    const input = path.join(root, 'input'); fs.writeFileSync(input, 'original input'); integrity.add(input, 64);
    if (outcome.startsWith('build') || outcome === 'diagnostic-build-complete') checkpointNativeBuild(report, diagnostics);
    if (outcome === 'input-drift') fs.writeFileSync(input, 'drifted input');
    const primary = outcome === 'source-failure' ? new Error('synthetic source preparation failure') : undefined;
    report.status = outcome; report.libraryBuiltBothAbis = report.dynamicAbiChecksPassedBothAbis = outcome === 'diagnostic-build-complete';
    const failure = finalizeBuildReport(output, diagnostics, integrity, report, primary), sealed = verifySealedOutput(root);
    if (outcome === 'input-drift') assert.match(failure.message, /Final input integrity failed/);
    else assert.equal(failure, primary);
    const saved = JSON.parse(fs.readFileSync(path.join(root, 'selinux-q-platform-build.json')));
    assert.equal(saved.status, primary ? 'blocked' : outcome === 'input-drift' ? 'blocked-input-drift' : outcome);
    assert.equal(saved.completionState, 'requires-valid-completion-seal'); assert.equal(sealed.status, saved.status);
    assert.equal(sealed.libraryBuiltBothAbis, outcome === 'diagnostic-build-complete');
    assert.equal(sealed.dynamicAbiChecksPassedBothAbis, outcome === 'diagnostic-build-complete');
    assert.equal(sealed.inputIntegrityUnchanged, outcome !== 'input-drift');
    for (const gate of Object.keys(closedGates())) assert.equal(saved[gate], false, gate);
    assert.equal(output.failed, false); assert.equal(diagnostics.failed, false);
  });
});

test('output captures every approved ancestor and rejects substitution or zero identities before effects', () => temporary(root => {
  const parent = path.join(root, 'parent'), outputRoot = path.join(parent, 'output'); fs.mkdirSync(outputRoot, { recursive: true });
  const writer = new Output(outputRoot); writer.write('owned', 'original');
  const held = `${parent}-held`; fs.renameSync(parent, held); fs.mkdirSync(parent); fs.renameSync(path.join(held, 'output'), outputRoot);
  assert.throws(() => writer.write('after-parent', 'blocked'), /ancestor|directory was substituted/);
  const zeroRoot = path.join(root, 'zero'); fs.mkdirSync(zeroRoot);
  const zeroInode = original => { const clone = Object.create(Object.getPrototypeOf(original)); Object.assign(clone, original, { ino: 0 }); return clone; };
  assert.throws(() => new Output(zeroRoot, undefined, { lstatSync: filename => zeroInode(fs.lstatSync(filename)) }), /Invalid filesystem identity/);
  const fileRoot = path.join(root, 'file'); fs.mkdirSync(fileRoot); const fileWriter = new Output(fileRoot); fileWriter.write('owned', 'preserve me');
  const originalLstat = fileWriter.lstatSync; const ownedFile = path.join(fileRoot, 'owned');
  fileWriter.lstatSync = filename => filename === ownedFile ? zeroInode(originalLstat(filename)) : originalLstat(filename);
  assert.throws(() => fileWriter.write('owned', 'replacement', { replace: true }), /Invalid filesystem identity|Owned output file changed/);
  assert.equal(fs.readFileSync(ownedFile, 'utf8'), 'preserve me');
}));

test('directory child changes and positive filesystem nlink conventions do not invalidate stable ancestors', () => temporary(root => {
  const parent = path.join(root, 'parent'), out = path.join(parent, 'output'); fs.mkdirSync(out, { recursive: true });
  const output = new Output(out), before = fs.lstatSync(parent);
  fs.mkdirSync(path.join(parent, 'unrelated-sibling'));
  assert.equal(fs.lstatSync(parent).ino, before.ino); output.mkdir('owned/a/b'); output.write('owned/a/b/file', 'exact');
  assert.ok(output.directories.has('/')); assert.ok(output.directories.has(parent)); assert.doesNotThrow(() => output.scan());
  const constant = path.join(root, 'constant'); fs.mkdirSync(constant);
  const lstatSync = filename => {
    const stat = fs.lstatSync(filename); if (!stat.isDirectory()) return stat;
    return Object.assign(Object.create(Object.getPrototypeOf(stat)), stat, { nlink: 1 });
  };
  const writer = new Output(constant, undefined, { lstatSync }); writer.mkdir('one/two'); writer.write('one/two/file', 'single link file');
  assert.equal(fs.lstatSync(writer.filename('one/two/file')).nlink, 1); assert.doesNotThrow(() => writer.scan());
}));

test('directory identity validation rejects invalid nlink metadata and enumeration rejects unreserved directories', () => {
  for (const nlink of [0, -1, 0.5, NaN, Infinity]) temporary(root => {
    const lstatSync = filename => { const stat = fs.lstatSync(filename); return Object.assign(Object.create(Object.getPrototypeOf(stat)), stat, { nlink }); };
    assert.throws(() => new Output(root, undefined, { lstatSync }), /Invalid filesystem identity/);
  });
  temporary(root => {
    const output = new Output(root); fs.mkdirSync(path.join(root, 'foreign-directory'));
    assert.throws(() => output.write('after', 'blocked'), /Unreserved output directory/);
    assert.equal(fs.existsSync(path.join(root, 'after')), false); assert.equal(output.failed, true);
  });
});

test('final integrity detects input mutation and records failures instead of dropping them', () => temporary(root => {
  const file = path.join(root, 'input'); fs.writeFileSync(file, 'same'); const i = new Integrity(); i.add(file, 10, { bytes: 4, sha256: sha256('same') });
  assert.equal(i.check().unchanged, true); fs.writeFileSync(file, 'else'); assert.equal(i.check().unchanged, false);
  assert.throws(() => i.add(file, 10), /Registered input changed/); fs.unlinkSync(file); assert.equal(i.check().files[0].unchanged, false);
}));

test('final seal binds all files and the complete report/summary facts, including partial-failure artifacts', () => temporary(root => {
  const output = new Output(root), facts = { status: 'blocked', inputIntegrityUnchanged: true, nativeBuildExecuted: false, libraryBuiltBothAbis: false, dynamicAbiChecksPassedBothAbis: false };
  const report = { schema: 2, ...closedGates(), ...facts, inputIntegrity: { unchanged: true } };
  output.write('selinux-q-platform-build.json', JSON.stringify(report)); const summary = 'Status: blocked.\n'; output.write('summary.md', summary);
  output.write('evidence/log.txt', 'exact bounded evidence'); sealOutput(output, facts);
  assert.equal(verifySealedOutput(root).status, 'blocked');
  fs.writeFileSync(path.join(root, 'summary.md'), 'Status: passed.\n'); assert.throws(() => verifySealedOutput(root), /Sealed output changed/);
  fs.writeFileSync(path.join(root, 'summary.md'), summary);
  const completion = fs.readFileSync(path.join(root, 'completion.json')); const changed = JSON.parse(completion); changed.nativeBuildExecuted = true;
  fs.writeFileSync(path.join(root, 'completion.json'), JSON.stringify(changed)); assert.throws(() => verifySealedOutput(root), /facts differ/);
  fs.writeFileSync(path.join(root, 'completion.json'), completion); fs.writeFileSync(path.join(root, 'unrecorded'), 'extra');
  assert.throws(() => verifySealedOutput(root), /Unrecorded/); fs.unlinkSync(path.join(root, 'unrecorded'));
  fs.unlinkSync(path.join(root, 'completion.json')); assert.throws(() => verifySealedOutput(root), /ENOENT/);
}));

test('depfile parsing consumes system headers, line continuations and escaped spaces without expansions', () => {
  assert.deepEqual(parseDepfile('/out.o: /source.c \\\n /ndk/stdio.h /p/a\\ b.h /source.c\n', '/out.o'), ['/source.c', '/ndk/stdio.h', '/p/a b.h']);
  for (const text of ['/other: /x', '/out.o:', '/out.o: /x\n/other: /y', '/out.o: $(bad)', '/out.o: /x #rest', '/out.o: /bad\\q']) assert.throws(() => parseDepfile(text, '/out.o'));
});

test('consumed-header evidence rejects omitted units, unpinned Q headers and external includes', () => temporary(root => {
  const output = new Output(root); output.mkdir('work/sources/q'); output.mkdir('ndk');
  const source = output.write('work/sources/q/unit.c', '#include <header.h>\n'), header = output.write('work/sources/q/header.h', 'real Q header\n');
  const ndkHeader = output.write('ndk/stdio.h', 'real toolchain fixture\n');
  const items = [source, header].map(file => ({ path: file, bytes: fs.statSync(file).size, sha256: sha256(fs.readFileSync(file)), repository: 'pinned/q', revision: 'a'.repeat(40), gitBlob: 'b'.repeat(40) }));
  const config = { sourceRoot: path.join(root, 'work/sources'), manifest: { files: items } }, ndk = { root: path.join(root, 'ndk') };
  const dep = output.write('unit.d', `/unit.o: ${source} ${header} ${ndkHeader}\n`);
  assert.equal(consumedHeaders(dep, '/unit.o', source, config, ndk, new Integrity(), output).dependencies.length, 3);
  fs.writeFileSync(dep, `/unit.o: ${header} ${ndkHeader}\n`); assert.throws(() => consumedHeaders(dep, '/unit.o', source, config, ndk, new Integrity(), output), /omits/);
  fs.writeFileSync(dep, `/unit.o: ${source} ${ndkHeader} /outside/unpinned.h\n`); assert.throws(() => consumedHeaders(dep, '/unit.o', source, config, ndk, new Integrity(), output), /outside verified/);
  fs.writeFileSync(dep, `/unit.o: ${source} ${header} ${ndkHeader}\n`); assert.throws(() => consumedHeaders(dep, '/unit.o', source, { ...config, manifest: { files: [items[0]] } }, ndk, new Integrity(), output), /not in the verified/);
  fs.writeFileSync(header, 'changed Q header\n'); assert.throws(() => consumedHeaders(dep, '/unit.o', source, config, ndk, new Integrity(), output), /Pinned identity/);
}));

test('consumed-header evidence canonicalizes the NDK compiler bin/../sysroot spelling only inside the pinned NDK', () => temporary(root => {
  const output = new Output(root); output.mkdir('work/sources/q');
  const prebuilt = 'ndk/toolchains/llvm/prebuilt/linux-x86_64';
  output.mkdir(`${prebuilt}/bin`); output.mkdir(`${prebuilt}/sysroot/usr/include`);
  const source = output.write('work/sources/q/unit.c', '#include <header.h>\n');
  const header = output.write('work/sources/q/header.h', 'real Q header\n');
  const ndkHeader = output.write(`${prebuilt}/sysroot/usr/include/stdio.h`, 'real NDK header\n');
  const items = [source, header].map(file => ({ path: file, bytes: fs.statSync(file).size, sha256: sha256(fs.readFileSync(file)), repository: 'pinned/q', revision: 'a'.repeat(40), gitBlob: 'b'.repeat(40) }));
  const config = { sourceRoot: path.join(root, 'work/sources'), manifest: { files: items } }, ndk = { root: path.join(root, 'ndk') };
  const prefix = `${root}/${prebuilt}/bin/../sysroot/`;
  const depfileNdkHeader = `${prefix}usr/include/stdio.h`;
  const dep = output.write('unit.d', `/unit.o: ${source} ${header} ${depfileNdkHeader}\n`);
  const integrity = new Integrity();
  const result = consumedHeaders(dep, '/unit.o', source, config, ndk, integrity, output);
  assert.equal(result.dependencies.at(-1).path, ndkHeader); assert.equal(result.dependencies.at(-1).depfilePath, depfileNdkHeader);
  assert.deepEqual(result.dependencies.at(-1).provider, { ndkRevision: pins.ndkRevision });
  assert.equal(integrity.records.has(ndkHeader), true); assert.equal(integrity.records.has(depfileNdkHeader), false);
  fs.writeFileSync(dep, `/unit.o: ${source} ${header} ${ndkHeader}\n`);
  assert.equal(consumedHeaders(dep, '/unit.o', source, config, ndk, new Integrity(), output).dependencies.at(-1).depfilePath, undefined);
  for (const alias of [
    `${prefix}usr/./include/stdio.h`, `${prefix}usr/include/../include/stdio.h`, `${prefix}usr//include/stdio.h`,
    `${root}/${prebuilt}/./sysroot/usr/include/stdio.h`, `${root}/${prebuilt}/other/../sysroot/usr/include/stdio.h`,
    `${root}/ndk/../${prebuilt}/sysroot/usr/include/stdio.h`, `${prefix}../../../../../../foreign`,
    `${root}/outside/../${prebuilt}/sysroot/usr/include/stdio.h`, `${root}/ndk-other/bin/../../${prebuilt}/sysroot/usr/include/stdio.h`,
    `${root}/work/sources/q/./header.h`, `${root}/work/sources/q/../q/header.h`,
  ]) {
    fs.writeFileSync(dep, `/unit.o: ${source} ${header} ${alias}\n`);
    assert.throws(() => consumedHeaders(dep, '/unit.o', source, config, ndk, new Integrity(), output), /Noncanonical consumed header path/, alias);
  }
  for (const kind of ['symlink', 'hardlink']) {
    const linked = `${root}/${prebuilt}/sysroot/usr/include/${kind}.h`;
    if (kind === 'symlink') fs.symlinkSync(ndkHeader, linked); else fs.linkSync(ndkHeader, linked);
    fs.writeFileSync(dep, `/unit.o: ${source} ${header} ${prefix}usr/include/${kind}.h\n`);
    assert.throws(() => consumedHeaders(dep, '/unit.o', source, config, ndk, new Integrity(), output), /Symlink|one link/);
    fs.unlinkSync(linked);
  }
}));

test('pinned PCRE relative include requires both exact provider records, the consumed wrapper and unchanged bytes', {
  skip: !process.env.SELINUX_Q_PLATFORM_SOURCE_FIXTURE,
}, () => temporary(root => {
  const fixture = process.env.SELINUX_Q_PLATFORM_SOURCE_FIXTURE;
  const output = new Output(root); output.mkdir('work/sources/q'); output.mkdir('work/sources/pcreQ/include');
  output.mkdir('work/sources/pcreQ/dist2/src'); output.mkdir('ndk');
  const source = output.write('work/sources/q/unit.c', '#include <pcre2.h>\n');
  const ndkHeader = output.write('ndk/stdio.h', 'real NDK header fixture\n');
  const pin = pins.providers.pcreQ;
  const pcre = ['include/pcre2.h', 'dist2/src/pcre2.h.generic'].map(member => {
    const bytes = readBounded(path.join(fixture, 'work/sources/pcreQ', member), 4 * 1024 * 1024);
    assert.equal(sha256(bytes), pin.anchors[member]);
    const filename = output.write(`work/sources/pcreQ/${member}`, bytes);
    return { path: filename, key: 'pcreQ', member, repository: pin.repository, revision: pin.revision,
      bytes: bytes.length, sha256: sha256(bytes), gitBlob: gitHash('blob', bytes), alias: null };
  });
  const unit = { path: source, bytes: fs.statSync(source).size, sha256: sha256(fs.readFileSync(source)),
    repository: 'pinned/q', revision: 'a'.repeat(40), gitBlob: 'b'.repeat(40) };
  const config = { sourceRoot: path.join(root, 'work/sources'), manifest: { files: [unit, ...pcre] } }, ndk = { root: path.join(root, 'ndk') };
  const raw = `${root}/work/sources/pcreQ/include/../dist2/src/pcre2.h.generic`;
  const dep = output.write('unit.d', `/unit.o: ${source} ${pcre[0].path} ${raw} ${ndkHeader}\n`);
  const integrity = new Integrity(), result = consumedHeaders(dep, '/unit.o', source, config, ndk, integrity, output);
  const observed = result.dependencies.find(row => row.depfilePath === raw);
  assert.equal(observed.path, pcre[1].path); assert.equal(observed.sha256, pin.anchors['dist2/src/pcre2.h.generic']);
  assert.equal(observed.provider.revision, pin.revision); assert.equal(integrity.records.has(raw), false);
  for (const index of [0, 1]) for (const field of ['key', 'repository', 'revision', 'sha256']) {
    const files = [unit, ...pcre.map((row, i) => i === index ? { ...row, [field]: 'forged' } : row)];
    assert.throws(() => consumedHeaders(dep, '/unit.o', source, { ...config, manifest: { files } }, ndk, new Integrity(), output));
  }
  fs.writeFileSync(dep, `/unit.o: ${source} ${raw} ${ndkHeader}\n`);
  assert.throws(() => consumedHeaders(dep, '/unit.o', source, config, ndk, new Integrity(), output), /Noncanonical/);
  for (const invalid of [`${root}/work/sources/pcreQ/include/../dist2/src/./pcre2.h.generic`,
    `${root}/work/sources/pcreQ/include/../dist2/src/config.h.generic`, `${root}/work/sources/pcreQ/other/../dist2/src/pcre2.h.generic`]) {
    fs.writeFileSync(dep, `/unit.o: ${source} ${pcre[0].path} ${invalid} ${ndkHeader}\n`);
    assert.throws(() => consumedHeaders(dep, '/unit.o', source, config, ndk, new Integrity(), output), /Noncanonical/);
  }
  fs.writeFileSync(dep, `/unit.o: ${source} ${pcre[0].path} ${raw} ${ndkHeader}\n`);
  for (const row of pcre) {
    const bytes = fs.readFileSync(row.path); fs.writeFileSync(row.path, 'changed pinned PCRE input');
    assert.throws(() => consumedHeaders(dep, '/unit.o', source, config, ndk, new Integrity(), output), /Pinned identity/);
    fs.writeFileSync(row.path, bytes);
  }
}));

test('Git tree evidence detects altered IDs, entry bytes, duplicate names and unsafe paths', () => {
  const entry = { name: 'source.c', mode: 0o100644, type: 'blob', id: gitHash('blob', Buffer.from('real source\n')) };
  const bytes = Buffer.concat([Buffer.from(`100644 source.c\0`), Buffer.from(entry.id, 'hex')]), id = gitHash('tree', bytes);
  assert.equal(verifyTree({ id, entries: [entry] }, id).id, id);
  assert.throws(() => verifyTree({ id, entries: [{ ...entry, name: 'other.c' }] }, id), /content differs/);
  assert.throws(() => verifyTree({ id, entries: [entry, entry] }, id), /Invalid/);
  assert.throws(() => verifyTree({ id, entries: [{ ...entry, name: '..' }] }, id), /Invalid/);
  for (const member of ['../x', '/x', 'a//b', 'a/./b', 'a/../../x', 'a;command']) assert.throws(() => safeMember(member));
  assert.equal(aliasTarget('include/cutils/header.h', Buffer.from('../private/header.h')), 'include/private/header.h');
  for (const target of ['/external.h', '../../../external.h', '', 'header.h\n', 'bad\0header']) assert.throws(() => aliasTarget('include/cutils/header.h', Buffer.from(target)));
});

test('retained artifact uses the workflow upload common root and rejects competing, missing or aliased roots', () => temporary(root => {
  const workflow = fs.readFileSync(new URL('../.github/workflows/selinux-q-platform-build.yml', import.meta.url), 'utf8');
  const members = [...workflow.matchAll(/\$\{\{ runner.temp \}\}\/selinux-q-platform-build-\$\{\{ github.run_id \}\}\/([a-z/-]+)\/$/gm)].map(match => match[1]);
  assert.ok(members.includes('work/sources') && members.includes('tree-evidence') && members.includes('alias-evidence') && members.includes('work/frozen-inputs'));
  const cache = path.join(root, 'cache');
  for (const member of members) fs.mkdirSync(path.join(cache, member), { recursive: true });
  assert.deepEqual(sourceCachePaths(cache, root), { cacheDirectory: cache, sourceDirectory: path.join(cache, 'work/frozen-inputs') });
  assert.throws(() => sourceCachePaths(cache, cache), /strictly inside/);
  assert.throws(() => sourceCachePaths(`${cache}/.`, root), /canonical/);
  const competing = path.join(cache, 'another-build'); fs.mkdirSync(competing);
  assert.throws(() => sourceCachePaths(cache, root), /ambiguous/); fs.rmdirSync(competing);
  const wrapped = path.join(root, 'wrapped'); fs.mkdirSync(wrapped); fs.mkdirSync(path.join(wrapped, 'build-root'));
  assert.throws(() => sourceCachePaths(wrapped, root), /ambiguous/);
  const unexpected = path.join(cache, 'work/another-source'); fs.mkdirSync(unexpected);
  assert.throws(() => sourceCachePaths(cache, root), /work directory/); fs.rmdirSync(unexpected);
  fs.rmdirSync(path.join(cache, 'work/frozen-inputs'));
  assert.throws(() => sourceCachePaths(cache, root), /ENOENT/);
  fs.symlinkSync(path.join(cache, 'work/sources'), path.join(cache, 'work/frozen-inputs'));
  assert.throws(() => sourceCachePaths(cache, root), /Symlink/);
  const alias = path.join(root, 'alias'); fs.symlinkSync(cache, alias);
  assert.throws(() => sourceCachePaths(alias, root), /Symlink/);
}));

function retainedSourceFixture(root) {
  const cache = path.join(root, 'cache'), out = path.join(root, 'out'); fs.mkdirSync(cache); fs.mkdirSync(out);
  const write = (member, bytes) => { const filename = path.join(cache, member); fs.mkdirSync(path.dirname(filename), { recursive: true }); fs.writeFileSync(filename, bytes); return filename; };
  const bytes = Buffer.from('exact retained header\n'), link = Buffer.from('target.h');
  const entries = [{ name: 'alias.h', mode: 0o120000, type: 'blob', id: gitHash('blob', link) }, { name: 'target.h', mode: 0o100644, type: 'blob', id: gitHash('blob', bytes) }];
  const tree = { id: gitHash('tree', Buffer.concat(entries.map(e => Buffer.concat([Buffer.from(`${e.mode.toString(8)} ${e.name}\0`), Buffer.from(e.id, 'hex')])))), entries };
  write('tree-evidence/p/_root.json', JSON.stringify(tree)); write('alias-evidence/p/alias.h.link', link); write('work/sources/p/target.h', bytes);
  // A materialized alias copy from an artifact is not its authenticated link blob.
  write('work/sources/p/alias.h', 'ignored materialized alias copy');
  const providers = { p: { repository: 'platform/test', revision: 'a'.repeat(40), tree: tree.id, anchors: { 'target.h': sha256(bytes) } } };
  return { cache, out, write, bytes, tree, providers };
}

test('retained tree, blob, anchor, alias and filesystem integrity errors never fetch replacement bytes', async () => {
  for (const corruption of ['tree-content', 'tree-id', 'blob', 'anchor', 'alias', 'size', 'symlink', 'hardlink']) await temporary(async root => {
    const f = retainedSourceFixture(root), target = path.join(f.cache, 'work/sources/p/target.h');
    if (corruption === 'tree-content') { f.tree.entries[1].id = '0'.repeat(40); f.write('tree-evidence/p/_root.json', JSON.stringify(f.tree)); }
    if (corruption === 'tree-id') { f.tree.id = '0'.repeat(40); f.write('tree-evidence/p/_root.json', JSON.stringify(f.tree)); }
    if (corruption === 'blob') fs.writeFileSync(target, 'forged');
    if (corruption === 'anchor') f.providers.p.anchors['target.h'] = '0'.repeat(64);
    if (corruption === 'alias') f.write('alias-evidence/p/alias.h.link', 'forged.h');
    if (corruption === 'size') fs.writeFileSync(target, Buffer.alloc(MAX_FILE_BYTES + 1));
    if (corruption === 'symlink') { fs.renameSync(target, path.join(root, 'held')); fs.symlinkSync(path.join(root, 'held'), target); }
    if (corruption === 'hardlink') fs.linkSync(target, path.join(root, 'held'));
    let fetches = 0;
    const reader = new Gitiles(f.providers, new Output(f.out), { cacheDirectory: f.cache, integrity: new Integrity(), fetchBytes: async () => { fetches++; throw new Error('Unexpected replacement fetch'); } });
    await assert.rejects(reader.file('p', 'alias.h'), /Pinned tree|Pinned source|bounded|Symlink|one link/);
    assert.equal(fetches, 0, corruption);
  });
});

test('retained provider ancestor aliases reject with zero fetches even when the expected file is absent', async () => {
  for (const member of ['tree-evidence/p', 'work/sources/p', 'alias-evidence/p']) await temporary(async root => {
    const f = retainedSourceFixture(root), ancestor = path.join(f.cache, member);
    fs.mkdirSync(path.join(f.cache, 'work/frozen-inputs'));
    fs.renameSync(ancestor, path.join(root, 'held-provider'));
    fs.symlinkSync(path.join(root, 'absent-provider'), ancestor);
    // Layout validation does not traverse provider contents; the reader must
    // distinguish this dangling ancestor from a genuine optional cache miss.
    assert.equal(sourceCachePaths(f.cache, root).cacheDirectory, f.cache);
    let fetches = 0;
    const reader = new Gitiles(f.providers, new Output(f.out), { cacheDirectory: f.cache, integrity: new Integrity(), fetchBytes: async () => { fetches++; throw new Error('Unexpected ancestor fallback fetch'); } });
    await assert.rejects(reader.file('p', 'alias.h'), /Symlink/);
    assert.equal(fetches, 0, member);
  });
});

test('retained genuine source and alias omissions still fetch only their pinned missing blob', async () => {
  for (const [member, bytes] of [['work/sources/p/target.h', Buffer.from('exact retained header\n')], ['alias-evidence/p/alias.h.link', Buffer.from('target.h')]]) await temporary(async root => {
    const f = retainedSourceFixture(root); fs.unlinkSync(path.join(f.cache, member)); let fetches = 0;
    const reader = new Gitiles(f.providers, new Output(f.out), { cacheDirectory: f.cache, integrity: new Integrity(), fetchBytes: async url => {
      fetches++; assert.ok(url.endsWith(member.endsWith('.link') ? '/alias.h?format=TEXT' : '/target.h?format=TEXT'));
      return Buffer.from(bytes.toString('base64'));
    } });
    assert.deepEqual(fs.readFileSync((await reader.file('p', 'alias.h')).path), f.bytes); assert.equal(fetches, 1);
  });
});

test('retained sources avoid Gitiles 503 and only a genuine cache miss uses the existing three attempts', async () => temporary(async root => {
  const f = retainedSourceFixture(root); let fetches = 0; const delays = [], integrity = new Integrity();
  const unavailable = async () => { fetches++; return new Response('busy', { status: 503 }); };
  const fetchBytes = (url, limit) => boundedFetch(url, limit, { fetchImpl: unavailable, wait: async delay => delays.push(delay) });
  const reader = new Gitiles(f.providers, new Output(f.out), { cacheDirectory: f.cache, integrity, fetchBytes });
  assert.deepEqual(fs.readFileSync((await reader.file('p', 'alias.h')).path), f.bytes);
  assert.equal(fetches, 0); assert.equal(integrity.check().unchanged, true);
  fs.unlinkSync(path.join(f.cache, 'tree-evidence/p/_root.json'));
  const failed = path.join(root, 'failed'); fs.mkdirSync(failed);
  await assert.rejects(new Gitiles(f.providers, new Output(failed), { cacheDirectory: f.cache, fetchBytes }).file('p', 'alias.h'), /HTTP 503/);
  assert.equal(fetches, 3); assert.deepEqual(delays, [5000, 10000]);
  fetches = 0; delays.length = 0;
  const recovered = path.join(root, 'recovered'); fs.mkdirSync(recovered);
  const recoveringFetch = (url, limit) => boundedFetch(url, limit, {
    fetchImpl: async () => ++fetches < 3 ? new Response('busy', { status: 503 }) : new Response(")]}'\n" + JSON.stringify(f.tree)),
    wait: async delay => delays.push(delay),
  });
  const result = await new Gitiles(f.providers, new Output(recovered), { cacheDirectory: f.cache, fetchBytes: recoveringFetch }).file('p', 'alias.h');
  assert.deepEqual(fs.readFileSync(result.path), f.bytes); assert.equal(fetches, 3); assert.deepEqual(delays, [5000, 10000]);
}));

test('real pinned source aliases materialize exact target bytes without creating filesystem symlinks', async () => {
  const root = fs.mkdtempSync(path.join(fixtureRoot, 'selinux-q-alias-'));
  try {
    const cache = path.join(root, 'cache'), out = path.join(root, 'out'); fs.mkdirSync(cache); fs.mkdirSync(out);
    const write = (name, bytes) => { const f = path.join(cache, name); fs.mkdirSync(path.dirname(f), { recursive: true }); fs.writeFileSync(f, bytes); };
    const tree = entries => {
      const bytes = Buffer.concat(entries.map(e => Buffer.concat([Buffer.from(`${e.mode.toString(8)} ${e.name}\0`), Buffer.from(e.id, 'hex')])));
      return { id: gitHash('tree', bytes), entries };
    };
    const targetBytes = Buffer.from('exact upstream header\n'), link = Buffer.from('target.h');
    const leaf = tree([{ name: 'alias.h', mode: 0o120000, type: 'blob', id: gitHash('blob', link) }, { name: 'target.h', mode: 0o100644, type: 'blob', id: gitHash('blob', targetBytes) }]);
    const top = tree([{ name: 'include', mode: 0o040000, type: 'tree', id: leaf.id }]);
    write('tree-evidence/p/_root.json', JSON.stringify(top)); write('tree-evidence/p/include.json', JSON.stringify(leaf));
    write('alias-evidence/p/include/alias.h.link', link); write('work/sources/p/include/target.h', targetBytes);
    const integrity = new Integrity(), reader = new Gitiles({ p: { repository: 'pinned/test', revision: 'a'.repeat(40), tree: top.id } }, new Output(out), { cacheDirectory: cache, integrity });
    const result = await reader.file('p', 'include/alias.h');
    assert.equal(result.gitBlob, gitHash('blob', link)); assert.equal(result.contentGitBlob, gitHash('blob', targetBytes));
    assert.equal(result.alias.targetMember, 'include/target.h'); assert.deepEqual(fs.readFileSync(result.path), targetBytes);
    assert.equal(fs.lstatSync(result.path).isFile(), true); assert.equal(fs.lstatSync(result.path).isSymbolicLink(), false);
    assert.equal(integrity.check().unchanged, true);
    write('work/sources/p/include/target.h', 'forged'); assert.equal(integrity.check().unchanged, false);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('approved frozen JS import closure verifies every hash before evaluating code', async () => {
  const root = fs.mkdtempSync(path.join(fixtureRoot, 'selinux-q-import-'));
  try {
    fs.mkdirSync(path.join(root, 'scripts')); const file = path.join(root, 'scripts/selinux-system-ext-backport.mjs');
    fs.writeFileSync(file, 'globalThis.__selinuxQUnapprovedEvaluated = true;');
    await assert.rejects(frozenBackport(root, { frozenModules: { 'scripts/selinux-system-ext-backport.mjs': '0'.repeat(64) } }, new Integrity()), /Pinned identity differs/);
    assert.equal(globalThis.__selinuxQUnapprovedEvaluated, undefined);
    const main = Buffer.from('import "./dependency.mjs"; globalThis.__selinuxQUnapprovedEvaluated = true;');
    fs.writeFileSync(file, main); fs.writeFileSync(path.join(root, 'scripts/dependency.mjs'), 'globalThis.__selinuxQUnapprovedEvaluated = true;');
    await assert.rejects(frozenBackport(root, { frozenModules: { 'scripts/selinux-system-ext-backport.mjs': sha256(main), 'scripts/dependency.mjs': '0'.repeat(64) } }, new Integrity()), /Pinned identity differs/);
    assert.equal(globalThis.__selinuxQUnapprovedEvaluated, undefined);
    const approved = await frozenBackport(process.cwd(), pins, new Integrity()); assert.equal(typeof approved.patchSource, 'function');
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('backport source fetch retries 429 within fixed attempts and refuses oversized or failed responses', async () => {
  let calls = 0; const delays = [];
  const bytes = await boundedFetch('https://fixture.invalid/pinned', 8, {
    fetchImpl: async (_url, options) => {
      assert.equal(options.redirect, 'error'); assert.ok(options.signal);
      return ++calls === 1 ? new Response('busy', {status:429,headers:{'retry-after':'90'}}) : new Response('exact');
    }, wait: async delay => delays.push(delay),
  });
  assert.equal(bytes.toString(), 'exact'); assert.equal(calls, 2); assert.deepEqual(delays, [15000]);
  calls = 0;
  await assert.rejects(boundedFetch('https://fixture.invalid/pinned', 8, {
    fetchImpl: async () => { calls++; return new Response('busy', {status:429}); }, wait: async () => {},
  }), /HTTP 429/); assert.equal(calls, 3);
  calls = 0;
  await assert.rejects(boundedFetch('https://fixture.invalid/pinned', 8, {
    fetchImpl: async () => { calls++; return new Response('absent', {status:404}); }, wait: async () => assert.fail('no permanent-status retry'),
  }), /HTTP 404/); assert.equal(calls, 1);
  await assert.rejects(boundedFetch('https://fixture.invalid/pinned', 8, {fetchImpl:async()=>new Response('123456789')}), /Oversized/);
});

test('sequential backport collection preserves exact pins and stops on corrupt base64 or checksum before acceptance', async () => temporary(async root => {
  const bytes = Buffer.from('small invented source\n');
  const pins = Array.from({length:18}, (_, i) => ({id:`fixture-${i}`,repository:'https://android.googlesource.com/platform/test',revision:'a'.repeat(40),member:'source.c',sha256:sha256(bytes)}));
  const target = path.join(root, 'good'); fs.mkdirSync(target); let active = 0, maximum = 0, calls = 0;
  const directory = await downloadBackportInputs(new Output(target), pins, async () => {
    active++; maximum = Math.max(maximum, active); await Promise.resolve(); active--; calls++; return Buffer.from(bytes.toString('base64'));
  });
  assert.equal(maximum, 1); assert.equal(calls, 18);
  for (const pin of pins) assert.deepEqual(fs.readFileSync(path.join(directory,pin.id+'.txt')), bytes);
  for (const [name, response, expected] of [['base64','not@base64',/base64/],['digest',Buffer.from('changed').toString('base64'),/checksum/]]) {
    const out=path.join(root,name);fs.mkdirSync(out);let attempts=0;
    await assert.rejects(downloadBackportInputs(new Output(out),pins,async()=>{attempts++;return Buffer.from(response);}),expected);
    assert.equal(attempts,1);assert.equal(fs.existsSync(path.join(out,'work/backport-inputs/fixture-0.txt')),false);
  }
}));

test('raw ELF parses both real layouts with provider-qualified imports, default versions and symbol kinds', () => {
  for (const wide of [false, true]) {
    const f = elfFixture(wide), parsed = parseElf(f.bytes, wide ? 'ELF64-machine183' : 'ELF32-machine40');
    assert.equal(parsed.soname, 'libselinux.so'); assert.deepEqual(parsed.needed, ['libc.so']);
    assert.deepEqual(parsed.imports.map(({ name, version, provider, binding, type }) => ({ name, version, provider, binding, type })), [{ name: 'api', version: 'Q_API', provider: 'libc.so', binding: 'GLOBAL', type: 'FUNC' }]);
    assert.deepEqual(parsed.exports.map(({ name, version, type, size }) => ({ name, version, type, size })), [{ name: 'fn', version: 'Q_DEF', type: 'FUNC', size: 8 }, { name: 'data', version: null, type: 'OBJECT', size: 8 }]);
    assert.deepEqual(parsed.unsupported, []);
  }
});

for (const wide of [false, true]) {
  const abi = wide ? 'ELF64-machine183' : 'ELF32-machine40';
  test(`GNU independent header/auxiliary layouts preserve exact imports and definitions on ${abi}`, () => {
    const reference = parseElf(gnuVersionFixture(wide, 'conventional').bytes, abi);
    assert.deepEqual(reference.needed, ['libc.so', 'libdl.so']);
    assert.deepEqual(reference.imports.map(({ name, version, provider, binding, type, size }) => ({ name, version, provider, binding, type, size })), [
      { name: 'data', version: 'Q_MORE', provider: 'libc.so', binding: 'WEAK', type: 'OBJECT', size: 8 },
      { name: 'api', version: 'Q_API', provider: 'libc.so', binding: 'GLOBAL', type: 'FUNC', size: 0 },
      { name: 'api_other', version: 'Q_EXTRA', provider: 'libdl.so', binding: 'GLOBAL', type: 'FUNC', size: 0 },
    ]);
    assert.deepEqual(reference.exports.map(({ name, version }) => ({ name, version })), [{ name: 'fn', version: 'Q_DEF' }]);
    for (const layout of ['headers-first', 'interleaved', 'gapped']) {
      const parsed = parseElf(gnuVersionFixture(wide, layout).bytes, abi);
      assert.deepEqual(parsed.imports, reference.imports, layout); assert.deepEqual(parsed.exports, reference.exports, layout);
      assert.deepEqual(parsed.unsupported, []);
      assert.deepEqual(parsed.versionTables.map(({ count, dynamicCount }) => [count, dynamicCount]), [[2, 2], [2, 2]]);
    }
  });

  test(`GNU ownership rejects header/auxiliary aliases and partial overlaps on ${abi}`, () => {
    for (const role of ['definition', 'need']) {
      const fixture = gnuVersionFixture(wide), spec = fixture.roles[role];
      const { base, headerSize, auxSize, auxField, countField, auxNextField, headers, auxiliaries } = spec;
      const mutation = (label, change) => {
        const copy = Buffer.from(fixture.bytes); change(copy);
        assert.throws(() => parseElf(copy), /version.*ownership.*overlap|version.*overlap.*ownership/, `${role}/${label}`);
      };
      for (const offset of [headers[1], headers[1] + 4]) mutation(`fixed header at ${offset}`, copy => copy.writeUInt32LE(offset, base + auxField));
      mutation('cross-owner exact alias', copy => {
        copy.writeUInt32LE(auxiliaries[1][0], base + auxField); copy.writeUInt16LE(1, base + countField);
        copy.writeUInt32LE(0, base + auxiliaries[1][0] + auxNextField);
        if (role === 'definition') copy.writeUInt32LE(elfHash('Q_DEF'), base + 8);
      });
      mutation('cross-owner partial overlap', copy => copy.writeUInt32LE(auxiliaries[0][0] + auxSize - 4 - headers[1], base + headers[1] + auxField));
      const ownHeader = Buffer.from(fixture.bytes); ownHeader.writeUInt32LE(headerSize - 4, base + auxField);
      assert.throws(() => parseElf(ownHeader), /version (definition|requirement) differs/);
    }
  });

  test(`GNU linked record counts, auxiliary counts, termination and bounds stay strict on ${abi}`, () => {
    for (const role of ['definition', 'need']) {
      const fixture = gnuVersionFixture(wide), spec = fixture.roles[role];
      const { base, size, headerSize, auxSize, countField, auxField, nextField, auxNextField, headers, auxiliaries } = spec;
      const multi = role === 'need' ? 0 : 1, first = auxiliaries[multi][0], last = auxiliaries[multi][1];
      const mutation = (label, change, expected = /version (chain|definition|requirement|table)/) => {
        const copy = Buffer.from(fixture.bytes); change(copy); assert.throws(() => parseElf(copy), expected, `${role}/${label}`);
      };
      mutation('zero record revision', copy => copy.writeUInt16LE(0, base));
      mutation('zero auxiliary count', copy => copy.writeUInt16LE(0, base + countField));
      mutation('short auxiliary count', copy => copy.writeUInt16LE(1, base + headers[multi] + countField));
      mutation('long auxiliary count', copy => copy.writeUInt16LE(3, base + headers[multi] + countField));
      mutation('zero nonterminal auxiliary link', copy => copy.writeUInt32LE(0, base + first + auxNextField));
      mutation('overlapping auxiliary step', copy => copy.writeUInt32LE(auxSize - 1, base + first + auxNextField));
      mutation('backward auxiliary cycle encoded unsigned', copy => copy.writeUInt32LE(0xffffffff - auxSize + 1, base + first + auxNextField));
      mutation('nonzero terminal auxiliary link', copy => copy.writeUInt32LE(auxSize, base + last + auxNextField));
      mutation('truncated first auxiliary', copy => copy.writeUInt32LE(size - auxSize + 1, base + auxField));
      mutation('overflowing first auxiliary', copy => copy.writeUInt32LE(0xffffffff, base + auxField));
      mutation('zero nonterminal header link', copy => copy.writeUInt32LE(0, base + nextField));
      mutation('overlapping fixed headers', copy => copy.writeUInt32LE(headerSize - 1, base + nextField));
      mutation('truncated fixed header', copy => copy.writeUInt32LE(size - headerSize + 1, base + nextField));
      mutation('backward header cycle encoded unsigned', copy => copy.writeUInt32LE(0xffffffff - headers[1] + 1, base + headers[1] + nextField));
      mutation('overflowing header link', copy => copy.writeUInt32LE(0xffffffff, base + nextField));
      for (const count of [0, 1, 3, 4097]) mutation(`matching dynamic/section count ${count}`, copy => {
        copy.writeUInt32LE(count, 3000 + spec.section * (wide ? 64 : 40) + (wide ? 44 : 28));
        const countTag = role === 'need' ? 0x6fffffff : 0x6ffffffd, tagIndex = fixture.tags.findIndex(([tag]) => tag === countTag);
        const at = 640 + tagIndex * (wide ? 16 : 8) + (wide ? 8 : 4);
        if (wide) copy.writeBigUInt64LE(BigInt(count), at); else copy.writeUInt32LE(count, at);
      });
    }
  });

  test(`GNU name, hash, flags and index evidence stays strict on ${abi}`, () => {
    for (const role of ['definition', 'need']) {
      const fixture = gnuVersionFixture(wide), spec = fixture.roles[role], { base, headers, auxiliaries } = spec;
      const first = base + auxiliaries[0][0], nameField = first + (role === 'need' ? 8 : 0);
      const mutation = (label, change, expected) => {
        const copy = Buffer.from(fixture.bytes); change(copy); assert.throws(() => parseElf(copy), expected, `${role}/${label}`);
      };
      mutation('empty name', copy => copy.writeUInt32LE(0, nameField), /version (definition|requirement) auxiliary differs/);
      mutation('outside dynstr', copy => copy.writeUInt32LE(fixture.sections[1].size, nameField), /string offset/);
      mutation('unsupported name byte', copy => copy.writeUInt8(0x20, 256 + copy.readUInt32LE(nameField)), /string contains unsupported bytes/);
      mutation('wrong hash', copy => copy.writeUInt32LE(0, role === 'need' ? first : base + 8), /hash\/flags/);
      mutation('unknown flags', copy => copy.writeUInt16LE(4, role === 'need' ? first + 4 : base + 2), /hash\/flags/);
      mutation('reserved zero index', copy => copy.writeUInt16LE(0, role === 'need' ? first + 6 : base + 4), /Ambiguous ELF version index/);
      mutation('duplicate index', copy => copy.writeUInt16LE(role === 'need' ? 3 : 1,
        role === 'need' ? base + auxiliaries[1][0] + 6 : base + headers[1] + 4), /Ambiguous ELF version index/);
      if (role === 'definition') mutation('invalid parent name', copy => copy.writeUInt32LE(fixture.sections[1].size, base + auxiliaries[1][1]), /string offset/);
      else mutation('provider absent from DT_NEEDED', copy => copy.writeUInt32LE(fixture.names['libselinux.so'], base + 4), /version requirement differs/);
    }
  });

  test(`GNU table tail and declared section bounds stay exact for interleaved records on ${abi}`, () => {
    for (const role of ['definition', 'need']) for (const delta of [-1, 1, 4]) {
      const fixture = gnuVersionFixture(wide, 'interleaved'), { section, size } = fixture.roles[role];
      fixture.setSection(section, { size: size + delta });
      assert.throws(() => parseElf(fixture.bytes), delta < 0 ? /auxiliary (out of range|differs)/ : /section\/count coverage/, `${role}/${delta}`);
    }
  });
}

test('ELF byte evidence rejects wrong ABI, endian, truncated ranges and dynamic/section disagreement', () => {
  assert.throws(() => parseElf(elfFixture().bytes, 'ELF32-machine40'), /ABI/);
  let f = elfFixture(); f.bytes[5] = 2; assert.throws(() => parseElf(f.bytes), /Unsupported ELF/);
  const arm = elfFixture(false); arm.w32(36, 0x05000400); assert.throws(() => parseElf(arm.bytes), /ABI flags/);
  f = elfFixture(); f.word(40, f.bytes.length - 10); assert.throws(() => parseElf(f.bytes), /outside file/);
  f = elfFixture(); f.word(640 + 2 * 16 + 8, 0x10000 + 255); assert.throws(() => parseElf(f.bytes), /address evidence/);
  f = elfFixture(); f.w32(1156, 1); assert.throws(() => parseElf(f.bytes), /version requirement/);
  f = elfFixture(); f.w16(1026, 99); assert.throws(() => parseElf(f.bytes), /version direction/);
});

test('raw VERDEF/VERNEED links, counts, dynamic associations and full byte coverage agree on both ABIs', () => {
  for (const wide of [false, true]) {
    for (const index of [5, 6]) {
      let f = elfFixture(wide), sh = 3000 + index * (wide ? 64 : 40);
      f.w32(sh + (wide ? 40 : 24), 0); assert.throws(() => parseElf(f.bytes), /version table identity/);
      f = elfFixture(wide); f.w32(sh + (wide ? 44 : 28), 2); assert.throws(() => parseElf(f.bytes), /version table identity/);
      f = elfFixture(wide); f.word(sh + (wide ? 32 : 20), f.sections[index].size + 4); assert.throws(() => parseElf(f.bytes), /section\/count coverage/);
    }
    const f = elfFixture(wide), parsed = parseElf(f.bytes);
    assert.ok(parsed.versionTables.every(v => v.linkedStringSection === parsed.dynamicSymbolTable.linkedStringSection && v.count === v.dynamicCount));
  }
});

test('all six unmapped VERSYM/VERDEF/VERNEED pointers are rejected for both ABI layouts', () => {
  for (const wide of [false, true]) for (const [sectionIndex, dynamicTag] of [[4, 0x6ffffff0], [5, 0x6ffffffc], [6, 0x6ffffffe]]) {
    const f = elfFixture(wide), address = 0x900000, section = 3000 + sectionIndex * (wide ? 64 : 40);
    f.word(section + (wide ? 16 : 12), address);
    const tagIndex = f.tags.findIndex(([tag]) => tag === dynamicTag); assert.ok(tagIndex >= 0);
    f.word(640 + tagIndex * (wide ? 16 : 8) + (wide ? 8 : 4), address);
    assert.throws(() => parseElf(f.bytes), /PT_LOAD mapping/);
  }
});

test('version tables require exact load-to-file mapping, full file coverage and overflow-safe ranges', () => {
  for (const wide of [false, true]) {
    for (const sectionIndex of [4, 5, 6]) {
      const field = 3000 + sectionIndex * (wide ? 64 : 40) + (wide ? 24 : 16);
      const wrongOffset = elfFixture(wide); wrongOffset.word(field, wrongOffset.sections[sectionIndex].offset + 1);
      assert.throws(() => parseElf(wrongOffset.bytes), /PT_LOAD mapping/);
      for (const bss of [false, true]) {
        const truncated = elfFixture(wide), cut = truncated.sections[sectionIndex].offset + truncated.sections[sectionIndex].size - 1;
        truncated.w16(wide ? 56 : 44, 3);
        truncated.word(64 + (wide ? 32 : 16), cut); truncated.word(64 + (wide ? 40 : 20), cut + (bss ? 1 : 0));
        const ph = 64 + 2 * (wide ? 56 : 32), start = cut + 1;
        truncated.w32(ph, 1); truncated.w32(ph + (wide ? 4 : 24), 4);
        truncated.word(ph + (wide ? 8 : 4), start); truncated.word(ph + (wide ? 16 : 8), 0x10000 + start);
        truncated.word(ph + (wide ? 32 : 16), truncated.bytes.length - start); truncated.word(ph + (wide ? 40 : 20), truncated.bytes.length - start);
        const label = { 4: 'VERSYM', 5: 'VERDEF', 6: 'VERNEED' }[sectionIndex];
        assert.throws(() => parseElf(truncated.bytes), new RegExp(`${label} has no unique complete PT_LOAD mapping`));
      }
    }
    const overflow = elfFixture(wide), sectionIndex = 5, field = 3000 + sectionIndex * (wide ? 64 : 40);
    const maximum = (wide ? Number.MAX_SAFE_INTEGER : 0xffffffff) - 3; overflow.word(field + (wide ? 16 : 12), maximum);
    const tagIndex = overflow.tags.findIndex(([tag]) => tag === 0x6ffffffc);
    overflow.word(640 + tagIndex * (wide ? 16 : 8) + (wide ? 8 : 4), maximum);
    assert.throws(() => parseElf(overflow.bytes), /overflows/);
    const loadOverflow = elfFixture(wide); loadOverflow.word(64 + (wide ? 16 : 8), maximum);
    assert.throws(() => parseElf(loadOverflow.bytes), /PT_LOAD virtual range overflows/);
  }
});

test('version tables cannot alias one another inside the same PT_LOAD mapping', () => {
  for (const wide of [false, true]) {
    const f = elfFixture(wide), verdefAddress = 0x10000 + 1088, verdefOffset = f.sections[5].offset;
    f.word(3000 + 4 * (wide ? 64 : 40) + (wide ? 16 : 12), verdefAddress);
    f.word(3000 + 4 * (wide ? 64 : 40) + (wide ? 24 : 16), verdefOffset);
    const tagIndex = f.tags.findIndex(([tag]) => tag === 0x6ffffff0);
    f.word(640 + tagIndex * (wide ? 16 : 8) + (wide ? 8 : 4), verdefAddress);
    assert.throws(() => parseElf(f.bytes), /overlap or alias|PT_LOAD mapping|symbol version table/);
  }
});

test('ELF hash tables must actually expose the claimed exports to a loader', () => {
  const f = elfFixture(); f.w32(1416, 3); assert.throws(() => parseElf(f.bytes), /export absent/);
  const cycle = elfFixture(); cycle.w32(1424, 1); assert.throws(() => parseElf(cycle.bytes), /hash cycle/);
  const version = elfFixture(); version.w32(1096, 0); assert.throws(() => parseElf(version.bytes), /definition hash/);
});

test('GNU hash lookup requires the correct bloom bits, chains and symbol-table bounds', () => {
  for (const wide of [false, true]) {
    const f = elfFixture(wide), offset = 1408, sh = 3000 + 9 * (wide ? 64 : 40), wordBytes = wide ? 8 : 4;
    const hash = name => { let h = 5381; for (const c of Buffer.from(name)) h = (Math.imul(h, 33) + c) >>> 0; return h; };
    // One bucket: definitions/import form a single complete chain beginning at dynsym[1].
    f.bytes.fill(0, offset, offset + 64); f.w32(sh + 4, 0x6ffffff6); f.word(sh + (wide ? 32 : 20), 16 + wordBytes + 4 + 12);
    f.word(640 + 11 * (wide ? 16 : 8), 0x6ffffef5);
    f.w32(offset, 1); f.w32(offset + 4, 1); f.w32(offset + 8, 1); f.w32(offset + 12, 5);
    let bloom = 0n;
    for (const name of ['fn', 'data', 'api']) { const h = hash(name); bloom |= 1n << BigInt(h % (wordBytes * 8)); bloom |= 1n << BigInt((h >>> 5) % (wordBytes * 8)); }
    if (wide) f.bytes.writeBigUInt64LE(bloom, offset + 16); else f.w32(offset + 16, Number(bloom));
    f.w32(offset + 16 + wordBytes, 1);
    ['fn', 'data', 'api'].forEach((name, i) => f.w32(offset + 20 + wordBytes + i * 4, (hash(name) & ~1) | (i === 2 ? 1 : 0)));
    assert.equal(parseElf(f.bytes).exports.length, 2);
    f.word(offset + 16, 0); assert.throws(() => parseElf(f.bytes), /bloom filter/);
  }
});

test('ELF export section flags and ranges cannot masquerade as code/data proof', () => {
  const f = elfFixture(); f.word(3000 + 7 * 64 + 8, 2); assert.equal(parseElf(f.bytes).unsupported[0].reason, 'export-range/kind-unproved');
  const g = elfFixture(); g.word(512 + 24 + 8, 1); assert.equal(parseElf(g.bytes).unsupported[0].reason, 'export-range/kind-unproved');
});

test('TLS definitions require actual TLS segment/section extent, and raw default/weak flags remain distinct', () => {
  const f = elfFixture(), p = 64 + 2 * 56;
  f.w16(56, 3); f.w32(p, 7); f.w32(p + 4, 4); f.word(p + 8, 1344); f.word(p + 16, 0x10000 + 1344); f.word(p + 32, 32); f.word(p + 40, 32);
  f.word(3000 + 8 * 64 + 8, 0x403); f.bytes[512 + 2 * 24 + 4] = 0x16; f.word(512 + 2 * 24 + 8, 0);
  f.w16(1026, 0x8002); f.bytes[512 + 3 * 24 + 4] = 0x22;
  const parsed = parseElf(f.bytes); assert.equal(parsed.exports[0].default, false); assert.equal(parsed.exports[1].type, 'TLS'); assert.equal(parsed.imports[0].binding, 'WEAK'); assert.deepEqual(parsed.unsupported, []);
  f.word(p + 32, 4); f.word(p + 40, 4); assert.equal(parseElf(f.bytes).unsupported.some(s => s.name === 'data' && s.reason === 'export-range/kind-unproved'), true);
});

test('export ABI compares binding, versions/defaults, visibility, kind and applicable data sizes', () => {
  const expected = [symbol('fn', { version: 'Q', size: 8 }), symbol('object', { type: 'OBJECT', size: 8 }), symbol('tls', { type: 'TLS', size: 4, binding: 'WEAK' })];
  assert.equal(compareExports([{ ...expected[0], size: 100 }, ...expected.slice(1)], expected), true); // Function code length is not a data-layout obligation.
  for (const [index, patch] of [[0, { version: 'R' }], [0, { default: false }], [0, { binding: 'WEAK' }], [0, { type: 'IFUNC' }], [1, { size: 16 }], [1, { visibility: 'HIDDEN' }], [2, { size: 0 }], [2, { type: 'NOTYPE' }]]) {
    const actual = structuredClone(expected); Object.assign(actual[index], patch); assert.equal(compareExports(actual, expected), false);
  }
  assert.equal(compareExports([...expected, expected[0]], expected), false);
  assert.equal(compareExports([symbol('ambiguous', { type: 'NOTYPE' })], [symbol('ambiguous', { type: 'NOTYPE' })]), false);
});

test('dependency audit follows complete transitive edges with exact ABI, provider and version requirements', () => {
  const root = library('root.so', { needed: ['a.so'], imports: [symbol('a', { version: 'Q_A', provider: 'a.so' })] });
  const a = library('a.so', { needed: ['b.so'], imports: [symbol('b', { version: 'Q_B', provider: 'b.so' })], exports: [symbol('a', { version: 'Q_A' })] });
  const b = library('b.so', { exports: [symbol('b', { version: 'Q_B' })] });
  assert.equal(inspectDependencyClosure(root, [a, b]).passed, true);
  assert.equal(inspectDependencyClosure(root, [a]).gaps.some(g => g.reason === 'missing-provider' && g.name === 'b.so'), true);
  assert.equal(inspectDependencyClosure(root, [a, { ...b, abi: 'ELF32-machine40' }]).passed, false);
  assert.equal(inspectDependencyClosure(root, [a, { ...b, exports: [symbol('b')] }]).passed, false);
  assert.equal(inspectDependencyClosure(root, [a, { ...b, exports: [symbol('b', { version: 'Q_C' })] }]).passed, false);
  assert.equal(inspectDependencyClosure(root, [a, b, { ...b }]).passed, false);
});

test('same-named symbols in the wrong version-provider library never satisfy a qualified import', () => {
  const root = library('root.so', { needed: ['a.so', 'b.so'], imports: [symbol('api', { version: 'Q', provider: 'a.so' })] });
  const a = library('a.so'), b = library('b.so', { exports: [symbol('api', { version: 'Q' })] });
  assert.equal(inspectDependencyClosure(root, [a, b]).passed, false);
  assert.equal(inspectDependencyClosure({ ...root, needed: ['b.so'] }, [b]).gaps[0].reason, 'version-provider-not-needed');
});

test('weak imports have full type/version/size obligations and unresolved weak NOTYPE remains blocked', () => {
  const request = symbol('weak', { binding: 'WEAK' }), root = library('root.so', { needed: ['a.so'], imports: [request] });
  const a = library('a.so', { exports: [symbol('weak')] });
  assert.equal(inspectDependencyClosure(root, [a]).passed, true);
  assert.equal(inspectDependencyClosure(root, [{ ...a, exports: [] }]).passed, false);
  assert.equal(inspectDependencyClosure({ ...root, imports: [{ ...request, type: 'NOTYPE' }] }, [a]).gaps[0].reason, 'NOTYPE-kind-unproved');
  for (const [requestSize, providerSize, success] of [[8, 8, true], [8, 16, false], [0, 8, false], [8, 0, false]]) {
    const r = { ...root, imports: [symbol('weak', { binding: 'WEAK', type: 'TLS', size: requestSize })] };
    const p = { ...a, exports: [symbol('weak', { binding: 'WEAK', type: 'TLS', size: providerSize })] };
    assert.equal(inspectDependencyClosure(r, [p]).passed, success);
  }
});

test('HIDDEN/INTERNAL undefined GLOBAL/WEAK requests and IFUNC resolvers cannot gain external coverage', () => {
  for (const abi of ABIS.map(a => a.key)) for (const binding of ['GLOBAL', 'WEAK']) for (const visibility of ['HIDDEN', 'INTERNAL']) {
    const root = library('root.so', { abi, needed: ['a.so'], imports: [symbol('api', { binding, visibility })] });
    assert.equal(inspectDependencyClosure(root, [library('a.so', { abi, exports: [symbol('api')] })]).gaps[0].reason, 'undefined-nondefault-visibility');
  }
  const root = library('root.so', { needed: ['a.so'], imports: [symbol('api', { type: 'IFUNC' })] });
  assert.equal(inspectDependencyClosure(root, [library('a.so', { exports: [symbol('api', { type: 'IFUNC' })] })]).gaps[0].reason, 'IFUNC-resolver-unproved');
  assert.equal(compareExports([symbol('api', { type: 'IFUNC' })], [symbol('api', { type: 'IFUNC' })]), false);
});

test('unversioned lookup uses only default aliases and multiple providers remain ambiguous', () => {
  const root = library('root.so', { needed: ['a.so', 'b.so'], imports: [symbol('api')] });
  const a = library('a.so', { exports: [symbol('api', { version: 'Q', default: false })] }), b = library('b.so');
  assert.equal(inspectDependencyClosure(root, [a, b]).passed, false);
  a.exports[0].default = true; assert.equal(inspectDependencyClosure(root, [a, b]).passed, true);
  b.exports.push(symbol('api', { binding: 'WEAK' })); assert.equal(inspectDependencyClosure(root, [a, b]).gaps[0].reason, 'ambiguous-symbol-provider');
});

test('unknown loader scope and unsupported provider obligations remain blockers', () => {
  const root = library('root.so', { needed: ['a.so'] });
  for (const extra of [{ runpath: '/elsewhere' }, { filterTags: [0x7fffffff] }, { flags1: 4 }, { unsupported: [{ name: 'x', reason: 'unproved' }] }]) assert.equal(inspectDependencyClosure(root, [library('a.so', extra)]).passed, false);
});

test('build flags include the Soong Q global ANDROID define for both ABIs without weakening diagnostics', () => {
  const roots = Object.fromEntries(Object.keys(pins.providers).map(key => [key, `/q/${key}`]));
  for (const abi of ABIS) {
    const flags = buildFlags(abi.triple, roots);
    assert.equal(flags.filter(flag => flag === '-DANDROID').length, 1, abi.name);
    assert.equal(flags[flags.indexOf('-target') + 1], abi.triple);
    assert.ok(flags.includes('-Werror'));
    for (const flag of ['-w', '-Wno-error', '-Wno-implicit-function-declaration', '-Wno-error=implicit-function-declaration']) assert.equal(flags.includes(flag), false);
  }
});

test('exact donor link plan uses no search paths, no NDK DSO defaults and no missing-provider fallback', () => {
  for (const abi of ABIS) {
    const providers = pins.donorProviders[abi.key]['libselinux.so'].needed.map(name => ({ soname: name, abi: abi.key, sha256: '1'.repeat(64), path: `/donor/${abi.directory}/${name}` }));
    const args = explicitLinkArgs(abi, ['/objects/a.o'], providers, '/ndk/builtins.a', '/source/exported.map', '/out/libselinux.so', '/out/link.map');
    for (const flag of ['-nostdlib', '-nostartfiles', '-nodefaultlibs']) assert.ok(args.includes(flag));
    assert.equal(args.some(a => a.startsWith('-l') || a.startsWith('-L')), false);
    assert.equal(args.filter(a => a.startsWith('/donor/')).length, 8);
    assert.throws(() => explicitLinkArgs(abi, [], providers.slice(1), '/ndk/builtins.a', '/map', '/out', '/trace'), /absent/);
    assert.throws(() => explicitLinkArgs(abi, [], [...providers, providers[0]], '/ndk/builtins.a', '/map', '/out', '/trace'), /ambiguous/);
  }
  const roots = Object.fromEntries(Object.keys(pins.providers).map(key => [key, `/q/${key}`]));
  assert.ok(buildFlags(ABIS[0].triple, roots).includes('-I/q/selinuxQ/libselinux/src/android'));
});

test('cache provenance rejects forged source choices, duplicate members and traversal before provider reads', () => {
  const manifest = { schema: 1, source: pins.runtimeCache.source, files: [{ path: 'lib/libselinux.so', source: '/system/lib/libselinux.so', bytes: 100, sha256: '1'.repeat(64) }] };
  assert.equal(validateCacheManifest(manifest, 'vintf').size, 1);
  for (const bad of [{ ...manifest, source: { ...manifest.source, version: 'different' } }, { ...manifest, files: [...manifest.files, ...manifest.files] },
    { ...manifest, files: [{ ...manifest.files[0], path: '../lib/libselinux.so' }] }, { ...manifest, files: [{ ...manifest.files[0], bytes: -1 }] }]) assert.throws(() => validateCacheManifest(bad, 'vintf'));
  assert.notEqual(pins.runtimeCache['ELF64-machine183']['libm.so'].sha256, 'd51fe5a3ce41d2cdf46fda99bd3e0c10c2c81e39416ccaf1414c50063ba9f3f3');
});

test('runtime cache accepts versioned HIDL filenames copied by the VNDK producer', () => {
  const files = ABIS.flatMap(abi => [
    { path: `donor/bin/linker${abi.directory === 'lib64' ? '64' : ''}`, source: `/system/apex/com.android.runtime.release/bin/linker${abi.directory === 'lib64' ? '64' : ''}` },
    { path: `donor/${abi.directory}/libc++.so`, source: `/system/${abi.directory}/libc++.so` },
    { path: `vndk30/${abi.directory}/android.frameworks.automotive.display@1.0.so`, source: `/vayu/system/apex/com.android.vndk.current.apex!/${abi.directory}/android.frameworks.automotive.display@1.0.so` },
  ]).map(item => ({ ...item, bytes: 100, sha256: '1'.repeat(64) }));
  const manifest = { schema: 1, source: { donor: pins.runtimeCache.source }, files };
  const items = validateCacheManifest(manifest, 'runtime');
  assert.equal(items.size, files.length);
  for (const item of files) assert.equal(items.get(item.path), item);
});

test('runtime cache versioned names retain traversal, duplicate, size and record guards with useful diagnostics', () => {
  const item = { path: 'vndk30/lib/android.hardware.audio@2.0.so', source: '/vayu/system/apex/com.android.vndk.current.apex!/lib/android.hardware.audio@2.0.so', bytes: 100, sha256: '1'.repeat(64) };
  const manifest = { schema: 1, source: { donor: pins.runtimeCache.source }, files: [item] };
  const rejected = (files, index, reason) => assert.throws(() => validateCacheManifest({ ...manifest, files }, 'runtime'), error => {
    assert.match(error.message, /Unsafe\/duplicate cache provider entry/);
    assert.ok(error.message.includes(`runtime files[${index}]`));
    assert.ok(error.message.includes(reason));
    assert.ok(error.message.length < 1024);
    return true;
  });
  for (const member of ['/absolute@1.0.so', '../audio@2.0.so', 'vndk30//audio@2.0.so', 'vndk30/./audio@2.0.so', 'vndk30/../audio@2.0.so', 'vndk30/lib/audio@2.0.so/', 'vndk30\\audio@2.0.so', 'vndk30/$(id)@2.0.so', 'vndk30/audio;id@2.0.so', 'vndk30/audio @2.0.so', 'vndk30/audio!@2.0.so', 'vndk30/audio:@2.0.so', 'vndk30/audio\n@2.0.so', 'vndk30/audio\0@2.0.so']) rejected([{ ...item, path: member }], 0, 'invalid-path');
  rejected([item, { ...item }], 1, 'duplicate-path');
  for (const record of [null, [], 'not a record']) rejected([record], 0, 'invalid-record');
  rejected([{ ...item, path: null }], 0, 'invalid-path');
  for (const bytes of [0, -1, 0.5, '100', 32 * 1024 * 1024 + 1, Number.MAX_SAFE_INTEGER + 1]) rejected([{ ...item, bytes }], 0, 'invalid-bytes');
  for (const sha256 of ['invalid', 'A'.repeat(64), null, ['1'.repeat(64)]]) rejected([{ ...item, sha256 }], 0, 'invalid-sha256');
  rejected([{ ...item, source: null }], 0, 'invalid-source');
});

test('cache rejection diagnostics bound and escape untrusted paths without dumping records', () => {
  const item = { path: 'donor/lib/libc.so', source: '/system/lib/bootstrap/libc.so', bytes: 100, sha256: '1'.repeat(64) };
  const bad = { ...item, path: 'vndk30/lib/' + '\n\0\x1b'.repeat(2000), source: 'unreported-source-marker' };
  for (const kind of ['runtime', 'vintf']) {
    const manifest = { schema: 1, source: kind === 'runtime' ? { donor: pins.runtimeCache.source } : pins.runtimeCache.source, files: [item, bad] };
    assert.throws(() => validateCacheManifest(manifest, kind), error => {
      assert.ok(error.message.includes(`${kind} files[1]`)); assert.match(error.message, /invalid-path/);
      assert.ok(error.message.includes('path="vndk30/lib/')); assert.ok(error.message.includes('bytes=100'));
      assert.ok(error.message.length < 1024); assert.equal(/[\n\r\0\x1b]/.test(error.message), false);
      assert.equal(error.message.includes(bad.source), false); return true;
    });
  }
});

test('all ROM, policy, integration and device gates remain false', () => {
  assert.ok(Object.values(closedGates()).every(v => v === false));
  assert.deepEqual(VARIANTS, ['original', 'patched']); assert.equal(pins.androidBpSources.length, 44);
});

test('actual pinned small reports bind libselinux donor rows, prior control scope and diagnostic bionic hashes', { skip: !process.env.SELINUX_Q_PLATFORM_SMALL_REPORT_ROOT }, () => {
  const root = process.env.SELINUX_Q_PLATFORM_SMALL_REPORT_ROOT;
  const verified = (name, pin) => {
    const bytes = readBounded(path.join(root, name), 1024 * 1024);
    assert.equal(bytes.length, pin.bytes ?? pin.reportBytes); assert.equal(sha256(bytes), pin.sha256 ?? pin.reportSha256);
    return JSON.parse(bytes);
  };
  const policy = verified('policy-service-audit.json', pins.sourceAudit);
  assert.equal(policy.run, '48029499436'); assert.equal(policy.historical.neverallowStatementsInStock, 5350);
  assert.equal(policy.historical.neverallowConflictChecks, 16); assert.equal(policy.historical.conflictingCandidateAllows, 8);
  assert.equal(policy.strictControls.unchangedCandidate.compiled, false);
  for (const abi of ABIS) {
    const row = policy.binaries.find(b => b.role === 'donor' && b.abi === abi.key && b.logicalPath === `/system/${abi.directory}/libselinux.so`);
    assert.ok(row); const expected = pins.donorProviders[abi.key]['libselinux.so'];
    for (const k of ['bytes', 'sha256', 'needed']) assert.deepEqual(row[k], expected[k]);
  }
  const prior = verified('selinux-system-ext-backport.json', pins.priorBackportReport);
  assert.equal(prior.hostControlsPassed, true); assert.equal(prior.actualSource.fullLibselinuxBuildDemonstrated, false);
  assert.equal(prior.actualSource.probes.length, 8); assert.equal(prior.actualSource.probes.filter(p => p.passed).length, 0);
  assert.equal(prior.fullQInitBuildValidated, false); assert.equal(prior.historical.retained, true);
  const vintf = verified('vintf-backport.json', pins.vintfProvidersReport);
  for (const abi of ABIS) for (const [name, expected] of Object.entries(pins.donorProviders[abi.key])) {
    const row = vintf.donorDependencies.find(r => r.abi === abi.key && r.path === `${abi.directory}/${name}`); assert.ok(row);
    for (const k of ['bytes', 'sha256', 'needed']) assert.deepEqual(row[k], expected[k]);
  }
  const namespace = verified('rom-namespace-audit.json', pins.runtimeCache.evidence);
  assert.equal(namespace.run, '48046733908');
  for (const abi of ABIS) for (const [name, expected] of Object.entries(pins.runtimeCache[abi.key])) {
    const requested = name === 'ld-android.so' ? `/system/bin/linker${abi.directory === 'lib64' ? '64' : ''}` : `/system/${abi.directory}/${name}`;
    const row = namespace.donorRuntimeIdentities.find(r => r.abi === abi.key && r.requested === requested); assert.ok(row);
    assert.equal(row.priorHarnessSha256, expected.sha256); assert.equal(row.priorHarnessSource, expected.source);
    if (name === 'libm.so' && abi.directory === 'lib64') assert.equal(row.matchesPriorHarness, false);
  }
});

test('actual bounded Q source fixture verifies all 44 C files and complete provider tree chains', { skip: !process.env.SELINUX_Q_PLATFORM_SOURCE_FIXTURE }, () => {
  const root = process.env.SELINUX_Q_PLATFORM_SOURCE_FIXTURE; noSymlinks(root, { directory: true });
  const manifest = JSON.parse(readBounded(path.join(root, 'source-manifest.json'), 2 * 1024 * 1024));
  const sources = manifest.files.filter(item => item.key === 'selinuxQ' && pins.androidBpSources.some(s => item.member === `libselinux/${s}`));
  assert.equal(sources.length, 44);
  for (const [key, p] of Object.entries(pins.providers)) {
    verifyTree(JSON.parse(readBounded(path.join(root, `tree-evidence/${key}/_root.json`), 1024 * 1024)), p.tree);
  }
  for (const item of manifest.files) {
    const filename = path.join(root, 'work/sources', item.key, item.member), bytes = readBounded(filename, 4 * 1024 * 1024);
    assert.equal(bytes.length, item.bytes); assert.equal(sha256(bytes), item.sha256); assert.equal(gitHash('blob', bytes), item.contentGitBlob ?? item.gitBlob);
    if (item.alias) {
      const link = readBounded(path.join(root, 'alias-evidence', item.key, `${item.member}.link`), 4096);
      assert.equal(gitHash('blob', link), item.gitBlob); assert.equal(sha256(link), item.alias.sha256);
      assert.equal(aliasTarget(item.member, link), item.alias.targetMember);
      const target = manifest.files.find(f => f.key === item.key && f.member === item.alias.targetMember); assert.ok(target);
      assert.equal(target.sha256, item.sha256); assert.equal(target.contentGitBlob, item.contentGitBlob);
    }
    const parts = item.member.split('/'); let parent = '', expected = pins.providers[item.key].tree;
    for (let i = 0; i < parts.length; i++) {
      const tree = JSON.parse(readBounded(path.join(root, `tree-evidence/${item.key}/${parent || '_root'}.json`), 1024 * 1024)); verifyTree(tree, expected);
      const entry = tree.entries.find(e => e.name === parts[i]); assert.ok(entry);
      if (i === parts.length - 1) assert.equal(entry.id, item.gitBlob);
      else { expected = entry.id; parent = parent ? `${parent}/${parts[i]}` : parts[i]; }
    }
  }
  const bp = readBounded(path.join(root, 'work/sources/selinuxQ/libselinux/Android.bp'), 16384).toString('utf8');
  assert.equal(validateAndroidBp(bp).sourceCount, 44);
  assert.throws(() => validateAndroidBp(bp.replace('src/regex.c', 'src/unreviewed.c')), /checksum/);
});
