import * as path from 'node:path';
import { Gitiles, boundedFetch, MAX_FILE_BYTES, safeMember } from './sources.mjs';
import { readBounded, sha256, jsonBytes } from './io.mjs';

export const COLLECTION_LIMITS = Object.freeze({ requests: 1200, wireBytes: 32 * 1024 * 1024,
  files: 1000, trees: 192, deadlineMs: 20 * 60 * 1000 });

// This collector never executes the Blueprint, Go, C++ or proto files it reads.
export function namedModule(text, type, name) {
  if (!/^cc_[a-z_]+$/.test(type) || !/^[a-z0-9_-]+$/.test(name)) throw new Error('Invalid Blueprint selection');
  const modules = [...text.matchAll(new RegExp(`(?:^|\\n)${type} \\{[\\s\\S]*?\\n\\}`, 'g'))]
    .filter(match => new RegExp(`^    name: "${name}",$`, 'm').test(match[0]));
  if (modules.length !== 1) throw new Error(`Missing/ambiguous pinned module: ${name}`);
  return modules[0][0];
}

export function sourceList(text, target, name) {
  const body = namedModule(text, target.type, name);
  const lists = [...body.matchAll(/\bsrcs:\s*\[([^\]]*)\]/g)];
  if (lists.length !== 1) throw new Error(`Missing/ambiguous literal source list: ${name}`);
  const literal = lists[0][1];
  if (!/^\s*(?:"[A-Za-z0-9_.+/-]+"\s*,\s*)+$/.test(literal)) throw new Error('Unsupported literal source list');
  const sources = [...literal.matchAll(/"([^"]+)"/g)].map(match => safeMember(match[1]));
  if (sources.length !== target.sourceCount || new Set(sources).size !== sources.length
      || sha256(Buffer.from(`${sources.join('\n')}\n`)) !== target.sourceListSha256) throw new Error(`Pinned source expansion differs: ${name}`);
  return sources;
}

function literalList(body, field) {
  const matches = [...body.matchAll(new RegExp(`\\b${field}:\\s*\\[([^\\]]*)\\]`, 'g'))];
  if (matches.length !== 1 || !/^\s*(?:"[A-Za-z0-9_.+/-]+"\s*,?\s*)*$/.test(matches[0][1])) throw new Error(`Unsupported pinned ${field}`);
  return [...matches[0][1].matchAll(/"([^"]+)"/g)].map(match => match[1]);
}

export function verifyContracts(evidence, pins) {
  const text = (provider, member) => {
    const bytes = evidence.get(`${provider}/${member}`), expected = pins.providers[provider]?.anchors?.[member];
    if (!Buffer.isBuffer(bytes) || !expected || sha256(bytes) !== expected) throw new Error(`Recipe anchor differs: ${provider}/${member}`);
    return bytes.toString('utf8');
  };
  const init = text('coreQ', 'init/Android.bp'), protobuf = text('protobufQ', 'Android.bp');
  const libinit = sourceList(init, pins.targets.libinit, 'libinit');
  const aprotoc = sourceList(protobuf, pins.targets.aprotoc, 'aprotoc');
  const initBody = namedModule(init, 'cc_library_static', 'libinit');
  if (!/proto:\s*{\s*type: "lite",\s*export_proto_headers: true,\s*}/.test(initBody)
      || !libinit.includes('subcontext.proto') || !libinit.includes('persistent_properties.proto')) throw new Error('Q init proto contract differs');
  const main = literalList(namedModule(init, 'cc_binary', 'init_second_stage'), 'srcs');
  if (JSON.stringify(main) !== '["main.cpp"]') throw new Error('Q init second-stage source differs');
  const avb = namedModule(text('coreQ', 'fs_mgr/libfs_avb/Android.bp'), 'cc_library_static', 'libfs_avb');
  const fsMgr = text('coreQ', 'fs_mgr/Android.bp');
  if (JSON.stringify(literalList(avb, 'export_include_dirs')) !== '["include"]'
      || !literalList(avb, 'export_static_lib_headers').includes('libfstab')
      || !literalList(avb, 'static_libs').includes('libavb')
      || !literalList(namedModule(fsMgr, 'cc_library', 'libfs_mgr'), 'export_static_lib_headers').includes('libfs_avb')
      || JSON.stringify(literalList(namedModule(fsMgr, 'cc_library_static', 'libfstab'), 'export_include_dirs')) !== '["include_fstab"]') throw new Error('Q fs_avb export chain differs');
  if (JSON.stringify(literalList(namedModule(text('avbQ', 'Android.bp'), 'cc_library_static', 'libavb'), 'export_include_dirs')) !== '["."]'
      || JSON.stringify(literalList(namedModule(protobuf, 'cc_defaults', 'libprotobuf-cpp-lite-defaults'), 'export_include_dirs')) !== '["src"]'
      || !literalList(namedModule(init, 'cc_defaults', 'init_defaults'), 'shared_libs').includes('libfs_mgr')) throw new Error('Q provider include roots differ');
  if (!text('coreQ', 'init/subcontext.h').includes('"system/core/init/subcontext.pb.h"')
      || !text('coreQ', 'init/selinux.cpp').includes('<fs_avb/fs_avb.h>')) throw new Error('Observed include sites differ');
  const cc = text('soongQ', 'cc/proto.go'), rule = text('soongQ', 'android/proto.go');
  if (!cc.includes('flags.proto.OutParams = append(flags.proto.OutParams, "lite")')
      || !cc.includes('"-DGOOGLE_PROTOBUF_NO_RTTI"')
      || !rule.includes('CanonicalPathFromRoot: proptools.BoolDefault(p.Proto.Canonical_path_from_root, true)')
      || !rule.includes('HostToolPath(ctx, "aprotoc")')) throw new Error('Q Soong generation contract differs');
  const common = text('protobufQ', 'src/google/protobuf/stubs/common.h');
  for (const macro of ['GOOGLE_PROTOBUF_VERSION', 'GOOGLE_PROTOBUF_MIN_LIBRARY_VERSION', 'GOOGLE_PROTOBUF_MIN_PROTOC_VERSION']) {
    if (!new RegExp(`^#define ${macro} 3000000$`, 'm').test(common)) throw new Error('Q protobuf version differs');
  }
  const manifest = text('manifestQ', 'default.xml');
  if (!manifest.includes('<default revision="refs/tags/android-10.0.0_r1"')) throw new Error('Q release manifest differs');
  for (const repository of ['platform/system/core', 'platform/external/protobuf', 'platform/external/avb', 'platform/build/soong']) {
    if (!manifest.includes(`name="${repository}"`)) throw new Error('Q provider absent from release manifest');
  }
  return { libinit, main, aprotoc, protobufVersion: 3000000, protoType: 'lite', canonicalPathFromRoot: true };
}

export function generationPlan(contracts, pins) {
  const protos = contracts.libinit.filter(member => member.endsWith('.proto'));
  return { schema: 1, preparedOnly: true, generatorExecuted: false, generatedFilesProduced: false,
    platformSoongBuild: false, generatedHeaderStubs: false,
    hostTool: { module: 'aprotoc', ...pins.providers.protobufQ, sourceCount: contracts.aprotoc.length,
      sources: contracts.aprotoc, upstreamModule: 'Android.bp:285', built: false, executableAuthenticated: false,
      requiredHostProviders: ['libz', 'libc++_static'], hostProviderClosureValidated: false },
    runtime: { module: 'libprotobuf-cpp-lite', provider: 'protobufQ', protobufVersion: contracts.protobufVersion,
      includeRoot: 'work/sources/protobufQ/src', compileFlag: '-DGOOGLE_PROTOBUF_NO_RTTI', abiValidated: false },
    sourceLayoutRequired: { 'system/core': 'work/sources/coreQ', 'external/protobuf': 'work/sources/protobufQ' },
    generatedIncludeRoots: ['generated/proto', 'generated/proto/system/core/init'],
    sourceInputNotes: 'Create an authenticated AOSP-root layout before executing these commands; no layout or generated output is created by this collector.',
    commandsPreparedOnly: protos.map(member => {
      const input = `system/core/init/${member}`, stem = input.slice(0, -'.proto'.length);
      return { input, inputSha256: pins.providers.coreQ.anchors[`init/${member}`], cwd: '$AOSP_SOURCE_ROOT',
        argv: ['$AUTHENTICATED_Q_APROTOC', '--cpp_out=lite:$GENERATED_PROTO_ROOT',
          `--dependency_out=$GENERATED_PROTO_ROOT/${stem}.d`, '-I', '.', input],
        expectedOutputs: [`${stem}.pb.h`, `${stem}.pb.cc`],
        generatedHeaderOrSourceObserved: false, outputHashes: null };
    }),
    unresolvedProof: ['build and authenticate the complete Q aprotoc host target and its providers',
      'generate both real proto header/source pairs and retain dependency and invocation evidence',
      'compile generated sources against the matching Q lite runtime on both Android ABIs'] };
}

export function headerAllowed(member) {
  return /\.(h|inc|inl)$/.test(member) && !member.split('/').some(part => ['test', 'tests', 'testdata', 'testing'].includes(part));
}

export function boundedSourceFetch({ fetchImpl = globalThis.fetch, now = Date.now, limits = COLLECTION_LIMITS } = {}) {
  const started = now(), deadline = AbortSignal.timeout(limits.deadlineMs);
  let requests = 0, bytes = 0, failed = false;
  const check = () => {
    if (failed || now() - started >= limits.deadlineMs || deadline.aborted) {
      failed = true; throw new Error('Init source collection deadline/budget exhausted');
    }
  };
  const fetchBytes = async (url, limit) => {
    check();
    try {
      if (bytes >= limits.wireBytes) throw new Error('Init source wire budget exhausted');
      const value = await boundedFetch(url, Math.min(limit, limits.wireBytes - bytes), {
        fetchImpl: async (target, options) => {
          check(); if (requests >= limits.requests) throw new Error('Init source request budget exhausted');
          requests++;
          // Retrying an unavailable Gitiles object still consumes the request budget.
          return fetchImpl(target, { ...options, signal: AbortSignal.any([options.signal, deadline]) });
        },
      });
      bytes += value.length; check();
      if (bytes > limits.wireBytes) throw new Error('Init source wire budget exhausted');
      return value;
    } catch (error) { failed = true; throw error; }
  };
  return { fetchBytes, stats: () => ({ requests, bytes, failed, elapsedMs: now() - started }) };
}

export async function collectSources(output, integrity, pins, fetchBytes) {
  const reader = new Gitiles(pins.providers, output, { integrity, fetchBytes });
  const evidence = new Map();
  for (const [provider, pin] of Object.entries(pins.providers)) {
    for (const member of Object.keys(pin.anchors)) {
      const row = await reader.file(provider, member);
      evidence.set(`${provider}/${member}`, readBounded(row.path, MAX_FILE_BYTES));
    }
  }
  const contracts = verifyContracts(evidence, pins);
  const collect = async (provider, member) => {
    await reader.file(provider, member);
    if (reader.files.size > COLLECTION_LIMITS.files || reader.trees.size > COLLECTION_LIMITS.trees) throw new Error('Init source file/tree limit exceeded');
  };
  for (const member of [...contracts.libinit, ...contracts.main]) await collect('coreQ', `init/${member}`);
  for (const member of contracts.aprotoc) await collect('protobufQ', member);
  for (const [provider, directory] of pins.headerScopes) {
    // Traverse only selected header roots, never a ROM or an entire AOSP checkout.
    const queue = [directory];
    while (queue.length) {
      const current = queue.shift(), tree = await reader.tree(provider, current);
      if (reader.trees.size > COLLECTION_LIMITS.trees) throw new Error('Init source tree limit exceeded');
      for (const entry of tree.entries) {
        const member = `${current}/${entry.name}`;
        if (entry.type === 'tree') {
          if (!['test', 'tests', 'testdata', 'testing'].includes(entry.name)) queue.push(member);
        } else if (headerAllowed(member)) await collect(provider, member);
      }
    }
  }
  for (const row of reader.files.values()) integrity.add(row.path, MAX_FILE_BYTES, row);
  const plan = generationPlan(contracts, pins);
  const planPath = output.write('init-source-generation-plan.json', jsonBytes(plan));
  const manifest = { schema: 1, providers: pins.providers, sourceBytes: reader.total,
    headerScopes: pins.headerScopes, headerFilter: 'h/inc/inl; test/tests/testdata/testing directories excluded',
    libinitSources: contracts.libinit, initSecondStageSources: contracts.main,
    aprotocSources: contracts.aprotoc, files: [...reader.files.values()],
    treeEvidence: [...reader.trees.keys()].sort(), generatedFilesProduced: false,
    sourceIncludeRoots: [
      { provider: 'coreQ', member: 'fs_mgr/libfs_avb/include', module: 'libfs_avb',
        exportedThrough: ['libinit -> init_defaults.shared_libs:libfs_mgr', 'libfs_mgr.export_static_lib_headers:libfs_avb'] },
      { provider: 'coreQ', member: 'fs_mgr/include_fstab', module: 'libfstab', exportedThrough: ['libfs_avb.export_static_lib_headers:libfstab'] },
      { provider: 'avbQ', member: '.', module: 'libavb', requiredBy: 'fs_avb/fs_avb.h -> libavb/libavb.h' },
      { provider: 'protobufQ', member: 'src', module: 'libprotobuf-cpp-lite' }],
    completeInitIncludeClosure: false, completeInitLinkProviderClosure: false };
  const manifestPath = output.write('init-source-manifest.json', jsonBytes(manifest));
  return { sourceFiles: reader.files.size, sourceTrees: reader.trees.size, sourceBytes: reader.total,
    libinitCppSources: contracts.libinit.filter(member => member.endsWith('.cpp')).length,
    protoInputs: contracts.libinit.filter(member => member.endsWith('.proto')).length,
    aprotocSources: contracts.aprotoc.length, sourceManifest: path.basename(manifestPath),
    sourceManifestSha256: sha256(readBounded(manifestPath, 4 * 1024 * 1024)),
    generationPlan: path.basename(planPath), generationPlanSha256: sha256(readBounded(planPath, 128 * 1024)) };
}
