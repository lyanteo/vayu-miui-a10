import * as fs from 'node:fs';
import * as path from 'node:path';
import { tmpdir } from 'node:os';
import { createHash } from 'node:crypto';
import { execFileSync, spawnSync } from 'node:child_process';
import { gzipSync, gunzipSync } from 'node:zlib';
import { fileURLToPath } from 'node:url';
import { checkChecksum, fileHash, extractorKey, readVendorCache, vendorCacheDirectory } from './cache.mjs';
import { extractMember, files, parseReadelf } from './native-audit.mjs';
import { parseCil, donorPolicyCandidate } from './policy-backport.mjs';
import { bootHeader, cpioEntries } from './layout-audit.mjs';

const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const printCil = form => Array.isArray(form) ? `(${form.map(printCil).join(' ')})` : form;
const core = 'https://android.googlesource.com/platform/system/core';
const q = '5aa0e4241029c80617a8e98b07f7f48ab6b3a3d7';
const r = '6072de17cd812daf238092695f26a552d3122f8c';
const q47 = '1dea9a052b7f214c10a77d5ed6ffd3602722a817';

export const FIXED_ROMS = Object.freeze({
  donor: { device: 'raphael', android: '10', version: 'V12.0.6.0.QFKMIXM', md5: '07255317488e52a0962470a8e2622475' },
  base: { device: 'vayu', android: '11', version: 'V12.0.6.0.RJUMIXM', md5: 'eccd7da42b35f027c314b508d4675e31' },
});

export const SOURCE_REFERENCES = [
  { id: 'a10-selinux', repository: core, revision: q, member: 'init/selinux.cpp', sha256: 'd43ef97f27a60d3249da52d302163f069a4c6d09b24ecbaba4e4689ce48d15f0' },
  { id: 'a11-selinux', repository: core, revision: r, member: 'init/selinux.cpp', sha256: 'cd3a29557e746aec1bd6cdcb48bb28fb1899d1cae412b6ee7915dd0590096b60' },
  { id: 'a10-tokenizer', repository: core, revision: q47, member: 'init/tokenizer.cpp', sha256: '628de10a21b99a8bfd51be97082d6e7cb0accd0914917dc343de630cddf4dab9' },
  { id: 'a10-parser', repository: core, revision: q47, member: 'init/parser.cpp', sha256: '88351def62e1d49d9147fbb9bc985e6fb03800baf9ba56b5c4659dfc938e20f9' },
  { id: 'a12-optional-hash-pairs', repository: core, revision: '1d37c4499249b17f143df12cebc5ee9ea3600ce3', member: 'init/selinux.cpp', sha256: 'ba111d67b90cc5a1a9138c2b66c9f63444d93bd5fb0d52488d71f6666d86083b' },
  { id: 'a10-contexts', repository: 'https://android.googlesource.com/platform/external/selinux', revision: 'c4d3d93c335fbcd34b589b008ee27e5a2a590a43', member: 'libselinux/src/android/android_platform.c', sha256: 'bda1186c9ae85c00b062ac995eeda5c9addbe11d04d6f4a099da43d6eee6288f' },
  { id: 'a10-service-contexts', repository: 'https://android.googlesource.com/platform/external/selinux', revision: 'c4d3d93c335fbcd34b589b008ee27e5a2a590a43', member: 'libselinux/src/android/android.c', sha256: '223e4d4f5b0b485f349451d8a9f7230fced3ee7550dc60716e4b00e7617b4943' },
  { id: 'a10-ashmem', repository: core, revision: q, member: 'libcutils/ashmem-dev.cpp', sha256: 'af278f2583155f4cc195df565ce1da60cc976e553e9be362b54e4957e08e785c' },
  { id: 'a11-ashmem', repository: core, revision: r, member: 'libcutils/ashmem-dev.cpp', sha256: '5ac672ee3f124520b00a0fce958f9b388eaf4cb4b174fbd02ed6c33b7a84ffe2' },
  ...[
    ['a10-ashmemd', 'ashmemd.cpp', 'f33cc0f4a28d1d97736d846159421a8a95cc92133b69ea2e71d36e816c04c469'],
    ['a10-ashmemd-client', 'ashmemd_client.cpp', '310493ea4f5d8113ff0ec8453106ad62f9a2e0b4fcb28acab55821c677c2e469'],
    ['a10-ashmemd-init', 'ashmemd.rc', 'bcbfcbb7e338ebb68200e7d74bd497a9b1e0d4e49a9972fd2693c43a78df4996'],
  ].map(([id, member, sha256]) => ({ id, repository: 'https://android.googlesource.com/platform/system/ashmemd',
    revision: '7761e34bbb8d7956341c67b5e5c7677b6e7ad35c', member, sha256 })),
];

const subjects = [
  { id: 'vps', donor: 'vpsservice', stock: 'vendor_vpsservice', serviceType: 'vendor_vps_service', serviceName: 'vendor.vpsservice' },
  { id: 'perf', donor: 'perfservice', stock: 'vendor_perfservice', serviceType: 'vendor_perf_service', serviceName: 'vendor.perfservice' },
  { id: 'uce', donor: 'dataservice_app', stock: 'vendor_dataservice_app', serviceType: 'uce_service', serviceName: 'uce' },
  { id: 'ashmem', donor: 'ashmemd', stock: null, serviceType: 'ashmem_device_service', serviceName: 'ashmem_device_service' },
  { id: 'recovery', donor: 'install_recovery', stock: 'vendor_install_recovery', serviceType: null, serviceName: null },
];

export function requireHostedPolicyRunner(env = process.env, platform = process.platform) {
  if (platform !== 'linux' || env.GITHUB_ACTIONS !== 'true' || env.RUNNER_OS !== 'Linux'
    || env.RUNNER_ENVIRONMENT !== 'github-hosted') {
    throw new Error('ROM inspection is restricted to a GitHub-hosted Linux runner; local use requires --text-only');
  }
}

function verifySources(roms) {
  if (!Array.isArray(roms) || roms.length !== 2) throw new Error('Exactly the fixed ROM pair is required');
  for (const [role, expected] of Object.entries(FIXED_ROMS)) {
    const matches = roms.filter(rom => rom.role === role);
    if (matches.length !== 1 || Object.keys(expected).some(key => matches[0][key] !== expected[key])) {
      throw new Error(`Fixed source identity differs: ${role}`);
    }
  }
}

export function verifyHistory(platform, candidate) {
  verifySources(platform.source);
  verifySources(candidate.source);
  if (platform.vendorMappingVersion !== '30.0' || !platform.stockVayuCompiled
    || candidate.neverallowConflictChecks !== 16 || candidate.neverallowConflicts?.length !== 16
    || candidate.conflictingCandidateAllows !== 8
    || new Set(candidate.neverallowConflicts.map(item => item.allow)).size !== 8
    || candidate.neverallowStatementsInStock !== 5350
    || candidate.neverallowChecks?.find(item => item.name === 'stock')?.compiled !== true
    || candidate.neverallowChecks?.find(item => item.name === 'candidate')?.compiled !== false) {
    throw new Error('Historical strict stock/candidate evidence differs from 5350 neverallows / 16 conflicts / 8 allows');
  }
  return { sourceRun: '47925278802', stockPolicyRun: '47886464839',
    neverallowStatementsInStock: 5350, neverallowConflictChecks: 16, conflictingCandidateAllows: 8,
    stockStrictCompiled: true, candidateStrictCompiled: false,
    conflicts: candidate.neverallowConflicts, retainedUnchanged: true };
}

// Structural comparison only. Aliases describe a migration to investigate; no
// policy, executable label or app assignment is rewritten by this audit.
export function compareServiceDomains(policyTexts) {
  const donor = parseCil(policyTexts.get('donor/platform/plat_sepolicy.cil') ?? '');
  const stock = [...policyTexts].filter(([name]) => name.startsWith('vayu/') && name.endsWith('.cil')
    && !name.includes('/mapping/')).flatMap(([, text]) => parseCil(text));
  const memberships = (forms, domain) => [...new Set(forms.filter(form => form[0] === 'typeattributeset'
    && Array.isArray(form[2]) && form[2].includes(domain)).map(form => form[1]))].sort();
  const edges = (forms, domain, aliases = new Map()) => new Set(forms.filter(form => form[0] === 'allow'
    && form[1] === domain && Array.isArray(form[3]) && Array.isArray(form[3][1]))
    .flatMap(form => form[3][1].map(permission => `${aliases.get(form[2]) ?? form[2]}:${form[3][0]}:${permission}`)));
  return subjects.map(subject => {
    const aliases = new Map(subject.stock ? [[subject.donor, subject.stock], [`${subject.donor}_exec`, `${subject.stock}_exec`]] : []);
    const donorEdges = edges(donor, subject.donor, aliases);
    const stockEdges = subject.stock ? edges(stock, subject.stock) : new Set();
    const names = new Set([subject.donor, `${subject.donor}_exec`, subject.stock, `${subject.stock}_exec`, subject.serviceType].filter(Boolean));
    const contextEvidence = [...policyTexts].filter(([name]) => name.endsWith('_contexts')).flatMap(([filename, text]) =>
      text.split('\n').flatMap((line, index) => [...names].some(name => line.includes(`:${name}:`) || line.includes(`domain=${name} `))
        ? [{ filename, line: index + 1, text: line }] : []));
    const restrictionEvidence = stock.filter(form => form[0] === 'neverallow'
      && form[2] === subject.serviceType).map(printCil);
    return { ...subject, contextEvidence, restrictionEvidence, comparisonAliases: [...aliases].map(([source, target]) => ({ source, target })),
      donorAttributes: memberships(donor, subject.donor), stockAttributes: memberships(stock, subject.stock),
      donorDirectPermissions: [...donorEdges].sort(), stockDirectPermissions: [...stockEdges].sort(),
      donorPermissionsAbsentFromStockDirectRules: [...donorEdges].filter(edge => !stockEdges.has(edge)).sort(),
      stockPermissionsAbsentFromDonorDirectRules: [...stockEdges].filter(edge => !donorEdges.has(edge)).sort(),
      comparisonLimits: 'Direct allows only; attribute-derived access, constraints and effective permissions are not computed.',
      domainMigrationApplied: false, implementationCompatibilityProven: false };
  });
}

function initParseError(reason, filename, text, position, extra = {}) {
  const fragment = text.slice(Math.max(0, position.offset), position.offset + 240);
  const error = new Error(`${filename}:${position.line}:${position.column}: ${reason}; quoted fragment=${JSON.stringify(fragment)}`);
  Object.assign(error, { code: 'INIT_PARSE_ERROR', filename, line: position.line, column: position.column,
    offset: position.offset, fragment, fragmentTruncated: text.length - position.offset > 240, ...extra });
  return error;
}

// Mirrors next_token() from Android Q r47. Quoted spans copy every byte
// literally (including backslashes/newlines); escapes are decoded only outside
// quotes. Positions below count physical lines, including quoted newlines that
// the upstream parse_state.line counter itself does not count.
export function* tokenizeAndroidInit(text, filename = '<init>') {
  const source = `${text}\n`; // Parser::ParseData appends a newline before EOF.
  let offset = 0, line = 1, column = 1;
  const position = () => ({ offset, line, column });
  const advance = () => {
    const char = source[offset++];
    if (char === '\n') { line++; column = 1; } else column++;
    return char;
  };
  while (offset < source.length) {
    const char = source[offset];
    if (char === '\0') throw initParseError('Embedded NUL truncates init input', filename, text, position());
    if (char === ' ' || char === '\t' || char === '\r') { advance(); continue; }
    if (char === '\n') { const start = position(); advance(); yield { type: 'newline', ...start }; continue; }
    if (char === '#') {
      while (offset < source.length && source[offset] !== '\n' && source[offset] !== '\0') advance();
      continue;
    }
    const start = position();
    let value = '';
    while (offset < source.length) {
      const current = source[offset];
      if (current === '\0') throw initParseError('Embedded NUL truncates init token', filename, text, position());
      if (current === ' ' || current === '\t' || current === '\r') { advance(); break; }
      if (current === '\n') break; // The next call emits T_NEWLINE.
      if (current === '"') {
        const quoted = position();
        advance();
        while (offset < source.length && source[offset] !== '"' && source[offset] !== '\0') value += advance();
        if (offset === source.length || source[offset] === '\0') {
          throw initParseError('Unterminated init double quote at EOF', filename, text, quoted,
            { tokenLine: start.line, endLine: line, quoteLine: quoted.line });
        }
        advance();
        continue;
      }
      if (current === '\\') {
        advance();
        if (offset === source.length) break;
        const escaped = source[offset];
        if (escaped === '\r') {
          advance();
          if (source[offset] !== '\n') continue;
        }
        if (source[offset] === '\n') {
          advance();
          while (source[offset] === ' ' || source[offset] === '\t') advance();
          continue;
        }
        if (escaped === '\0') throw initParseError('Embedded NUL truncates init escape', filename, text, position());
        value += ({ n: '\n', r: '\r', t: '\t' })[escaped] ?? escaped;
        advance();
        continue;
      }
      value += advance(); // # inside a token is literal, not a comment.
    }
    yield { type: 'text', value, ...start, endLine: line };
  }
}

export function parseInitConfiguration(text, filename = '<init>') {
  const services = [], actions = [], imports = [];
  let section = null, fields = [], start;
  for (const token of tokenizeAndroidInit(text, filename)) {
    if (token.type === 'text') {
      if (!fields.length) start = token;
      fields.push(token.value); continue;
    }
    if (!fields.length) continue;
    const provenance = { filename, line: start.line, endLine: token.line };
    if (fields[0] === 'service') {
      if (fields.length < 3) throw initParseError('Malformed service: name and executable are required', filename, text, start);
      section = { ...provenance, name: fields[1], command: fields.slice(2), options: [] };
      services.push(section);
    } else if (fields[0] === 'on') {
      section = { ...provenance, trigger: fields.slice(1), commands: [] };
      actions.push(section);
    } else if (fields[0] === 'import') {
      if (fields.length !== 2) throw initParseError('Malformed import: exactly one path is required', filename, text, start);
      imports.push({ ...provenance, path: fields[1], expanded: false }); section = null;
    } else if (section?.options) section.options.push({ ...provenance, fields });
    else if (section?.commands) section.commands.push({ ...provenance, fields });
    fields = [];
  }
  if (fields.length) throw initParseError('Unterminated init continuation at EOF; Android Q would not dispatch these arguments', filename, text, start);
  return { services, actions, imports, tokenizerReference: 'a10-tokenizer', positionBasis: 'physical-source-lines',
    triggersEvaluated: false, importsResolved: false };
}

export function saveInitEvidence(text, filename, role, evidence) {
  fs.mkdirSync(evidence, { recursive: true });
  const evidenceName = `${hash(`${role}:${filename}`).slice(0, 16)}-init.rc.gz`;
  const identity = { role, path: filename, bytes: Buffer.byteLength(text), sha256: hash(text), sourceEvidence: evidenceName };
  const destination = path.join(evidence, evidenceName);
  if (fs.existsSync(destination)) {
    if (hash(gunzipSync(fs.readFileSync(destination))) !== identity.sha256) throw new Error(`Init evidence identity changed: ${role}:${filename}`);
  } else {
    fs.writeFileSync(destination, gzipSync(text));
    fs.appendFileSync(path.join(evidence, 'init-source-index.jsonl'), `${JSON.stringify(identity)}\n`);
  }
  return identity;
}

export function parseInitWithEvidence(text, filename, role, evidence) {
  // This index and the original input survive a tokenizer or section failure.
  const identity = saveInitEvidence(text, filename, role, evidence);
  try { return { ...identity, text, parsed: parseInitConfiguration(text, filename) }; }
  catch (error) {
    fs.writeFileSync(path.join(evidence, `${identity.sourceEvidence.slice(0, -3)}-parse-error.json`), JSON.stringify({
      ...identity, message: error.message, code: error.code, filename: error.filename ?? filename,
      line: error.line, column: error.column, fragment: error.fragment, fragmentTruncated: error.fragmentTruncated,
      tokenLine: error.tokenLine, quoteLine: error.quoteLine, endLine: error.endLine,
    }, null, 2));
    throw error;
  }
}

// Q r47 and R r48 require the named hash files, unlike S's paired-absence
// rule. Keep that version difference explicit instead of attributing a newer
// source's hash behavior to the unproven MIUI init binary.
export function modelPrecompiledHashes(manifest, generation) {
  if (!['a10', 'a11', 'a12'].includes(generation)) throw new Error('Unknown hash implementation');
  const has = name => manifest.has(name);
  // std::getline removes LF, but does not trim CR or other whitespace.
  const firstLine = name => String(manifest.get(name)?.text ?? '').split('\n')[0];
  const precompiled = ['/odm', '/vendor'].map(root => `${root}/etc/selinux/precompiled_sepolicy`).find(has) ?? null;
  const hashParts = generation === 'a10' ? ['plat', 'product'] : ['plat', 'system_ext', 'product'];
  const hashChecks = hashParts.map(part => {
    const partition = part === 'plat' ? 'system' : part;
    const actual = `/${partition}/etc/selinux/${part}_sepolicy_and_mapping.sha256`;
    const companion = precompiled ? `${precompiled}.${part}_sepolicy_and_mapping.sha256` : null;
    const actualPresent = has(actual), companionPresent = Boolean(companion && has(companion));
    const bothAbsent = !actualPresent && !companionPresent;
    const matches = Boolean(precompiled && actualPresent && companionPresent && firstLine(actual) && firstLine(actual) === firstLine(companion));
    const missingPairAllowed = generation === 'a12';
    const accepted = Boolean(precompiled && (matches || (missingPairAllowed && bothAbsent)));
    const reason = !precompiled ? 'no-precompiled-policy' : matches ? 'equal-nonempty-first-lines'
      : bothAbsent ? missingPairAllowed ? 'both-absent-optional-pair' : 'both-absent-required-pair'
        : !actualPresent || !companionPresent ? 'one-sided-hash-presence' : 'empty-or-different-first-lines';
    return { part, actual, companion, actualPresent, companionPresent, bothAbsent, missingPairAllowed, matches, accepted, reason };
  });
  return { generation, sourceReference: generation === 'a12' ? 'a12-optional-hash-pairs' : `${generation}-selinux`,
    precompiled, hashChecks, precompiledEligible: Boolean(precompiled && hashChecks.every(item => item.accepted)),
    actualInitControlFlowProven: false };
}

// File presence stands for a successful access/read; this does not execute init.
export function modelPolicyLoad(manifest, generation, { vendorMappingVersionFromReport } = {}) {
  if (!['a10', 'a11'].includes(generation)) throw new Error('Unknown loader generation');
  const has = name => manifest.has(name);
  const firstLine = name => String(manifest.get(name)?.text ?? '').split('\n')[0];
  const plat = '/system/etc/selinux/plat_sepolicy.cil';
  if (!has(plat)) return { generation, branch: 'monolithic', actualInitControlFlowProven: false };
  const hashes = modelPrecompiledHashes(manifest, generation);
  const { precompiled, hashChecks, precompiledEligible } = hashes;
  const versionFile = '/vendor/etc/selinux/plat_sepolicy_vers.txt';
  const version = has(versionFile) ? firstLine(versionFile) : vendorMappingVersionFromReport ?? '';
  const required = [plat, `/system/etc/selinux/mapping/${version}.cil`];
  const optional = generation === 'a11' ? [`/system/etc/selinux/mapping/${version}.compat.cil`,
    '/system_ext/etc/selinux/system_ext_sepolicy.cil', `/system_ext/etc/selinux/mapping/${version}.cil`] : [];
  optional.push('/product/etc/selinux/product_sepolicy.cil', `/product/etc/selinux/mapping/${version}.cil`);
  if (has('/vendor/etc/selinux/vendor_sepolicy.cil')) required.push('/vendor/etc/selinux/plat_pub_versioned.cil', '/vendor/etc/selinux/vendor_sepolicy.cil');
  else required.push('/vendor/etc/selinux/nonplat_sepolicy.cil');
  const orderedCilInputs = [required[0], required[1], ...optional.filter(has), ...required.slice(2),
    ...['/odm/etc/selinux/odm_sepolicy.cil'].filter(has)];
  return { generation, branch: precompiledEligible ? 'precompiled' : 'compile', precompiled, hashChecks,
    hashSourceReference: hashes.sourceReference,
    precompiledEligible, vendorMappingVersion: version, mappingVersionValid: /^\d+\.\d+$/.test(version),
    mappingVersionSource: has(versionFile) ? 'ROM-file-manifest' : vendorMappingVersionFromReport ? 'platform-policy-report' : 'missing',
    vendorVersionFileReadProven: has(versionFile),
    fallback: { orderedCilInputs, missingRequired: required.filter(name => !has(name)),
      ignoredSystemExt: generation === 'a10' ? [...manifest.keys()].filter(name => name.startsWith('/system_ext/etc/selinux/') && name.endsWith('.cil')) : [] },
    upstreamRuntimeDisablesNeverallowChecks: true, debugPolicyBranchModeled: false,
    actualInitControlFlowProven: false, policyLoadValidated: false };
}

export function modelAndroid10ContextDiscovery(manifest) {
  const classes = ['file', 'seapp', 'property', 'service', 'hwservice'];
  return { classes: classes.map(kind => {
    const partitions = kind === 'service' ? ['system', 'product', 'vendor'] : ['system', 'product', 'vendor', 'odm'];
    const searched = partitions.map(partition => {
      const prefix = partition === 'system' ? 'plat' : partition;
      const candidates = [`/${partition}/etc/selinux/${prefix}_${kind}_contexts`, `/${prefix}_${kind}_contexts`];
      if (partition === 'vendor') candidates.push(`/vendor/etc/selinux/nonplat_${kind}_contexts`, `/nonplat_${kind}_contexts`);
      return { partition, candidates, selected: candidates.find(name => manifest.has(name)) ?? null };
    });
    return { kind, searched, selected: searched.map(item => item.selected).filter(Boolean) };
  }), ignoredSystemExtContexts: [...manifest.keys()].filter(name => name.startsWith('/system_ext/etc/selinux/') && name.endsWith('_contexts')),
  sourceReferenceIds: ['a10-contexts', 'a10-service-contexts'],
  exactMiuiLibraryControlFlowProven: false, runtimeLabelSelectionValidated: false };
}

export function parseApkManifest(xmltree) {
  const attributes = [];
  let element = null;
  for (const [index, line] of xmltree.split('\n').entries()) {
    const node = line.match(/^\s*E:\s+(\S+)/);
    if (node) element = node[1];
    const attr = line.match(/^\s*A:\s+((?:android:)?(?:package|name|process|sharedUserId))(?:\([^)]*\))?="([^"]*)"/);
    if (attr) attributes.push({ element, name: attr[1], value: attr[2], line: index + 1 });
  }
  const packageName = attributes.find(item => item.element === 'manifest' && item.name === 'package')?.value ?? null;
  return { packageName, attributes, dataservicesLiterals: attributes.filter(item => item.value.includes('.dataservices')),
    runtimePackageIdentityVerified: false, platformSignatureVerified: false, seappAssignmentProven: false };
}

const markerPattern = /vendor\.vpsservice|vendor\.perfservice|ashmem_device_service|libashmemd_client\.so|openAshmemdFd|\/dev\/ashmem|sys\.use_memfd|(?:[/.](?:uce|Uce)[/.])|IUce|UceService|\.dataservices|install-recovery|\/dev\/block|applypatch|flash_image|plat_sepolicy|system_ext.*sepolicy|product.*sepolicy|vendor_sepolicy|precompiled_sepolicy|selinux_setup|second_stage/;

export function relevantBinaryStrings(bytes) {
  const strings = [];
  for (const match of bytes.toString('latin1').matchAll(/[\x20-\x7e]{4,}/g)) {
    if (markerPattern.test(match[0])) strings.push({ offset: match.index, text: match[0].slice(0, 512), truncated: match[0].length > 512 });
  }
  return { matches: strings.slice(0, 128), totalMatches: strings.length,
    capped: strings.length > 128, absenceProvesUnused: false, controlFlowProven: false };
}

export function parseDebugfsListing(text) {
  return text.split('\n').filter(line => line.startsWith('/')).flatMap(line => {
    const fields = line.split('/');
    if (fields.length < 8 || !/^\d+$/.test(fields[1]) || !/^[0-7]+$/.test(fields[2])) throw new Error('Unrecognized debugfs ls -p record');
    const name = fields[5];
    if (['.', '..', ''].includes(name) || Number(fields[1]) === 0) return [];
    validateImageBasename(name, 'parse-directory-listing');
    const mode = Number.parseInt(fields[2], 8);
    return [{ name, inode: Number(fields[1]), mode, uid: Number(fields[3]), gid: Number(fields[4]),
      size: fields[6] ? Number(fields[6]) : null, type: mode & 0xf000 }];
  });
}

export const ADAPTATION_OBLIGATIONS = [
  { group: 'vps/perf/UCE', conflictingAllows: 3, action: 'Migrate the actual executable/app assignment to the existing stock domains only after auditing startup, file labels, app identity, effective access, ABI and Binder protocol. Keep service names and registration behavior.',
    missingProof: ['effective permissions for donor binaries in stock domains', 'exact implementation and client protocol compatibility', 'full label and seapp selection by Android 10 libraries'] },
  { group: 'ashmem', conflictingAllows: 3, action: 'Trace each real libcutils/libashmemd_client caller. Adapt the shared-memory implementation and callers together, including memfd seals, size/protection, fd passing and any raw ashmem ioctl users; audit boot-time clients with no Binder driver access.',
    missingProof: ['real donor code paths and fallback use', 'kernel memfd/seal support and vendor fd consumers', 'app, zygote, installd and vold behavior without disallowed Binder/service access'] },
  { group: 'install_recovery', conflictingAllows: 2, action: 'Read the real script, startup condition and every target/helper. Replace broad DAC bypass with narrowly owned paths/UID/groups or a reviewed implementation preserving its intended recovery maintenance behavior.',
    missingProof: ['actual DAC ownership and mode of all script targets at runtime', 'required helper operations and capability inheritance', 'device-specific recovery maintenance requirement; no script may be executed in this audit'] },
  { group: 'policy-load', conflictingAllows: 0, action: 'Backport Android 11 split-policy and context discovery to a reviewed Android 10 loader, or build a coherent Android 10 policy/layout with explicit mapping/context integration. Verify fallback and precompiled hash branches independently.',
    missingProof: ['actual MIUI init and libselinux control flow', 'system_ext policy and all file/service/seapp context readers', 'policy version/kernel acceptance and full boot behavior'] },
];

function readPolicyTexts(root) {
  const texts = new Map();
  for (const filename of files(root)) {
    const name = path.relative(root, filename).split(path.sep).join('/');
    if (!/^(donor|vayu)\/(platform|vendor|system_ext|product|odm)\//.test(name)
      || !(name.endsWith('.cil') || name.endsWith('_contexts') || name.endsWith('.txt'))) continue;
    if (fs.statSync(filename).size > 16 * 1024 * 1024) throw new Error('Oversized policy text');
    texts.set(name, fs.readFileSync(filename, 'utf8'));
  }
  return texts;
}

function archivePolicyTexts(archive, root) {
  const names = execFileSync('tar', ['-tzf', archive], { encoding: 'utf8', maxBuffer: 1024 * 1024 }).trim().split('\n');
  for (const name of names) {
    if (name.endsWith('/')) continue;
    if (!/^(donor|vayu)\/(platform|vendor|system_ext|product|odm)\/[A-Za-z0-9_./-]+$/.test(name)
      || name.split('/').includes('..') || !(name.endsWith('.cil') || name.endsWith('_contexts') || name.endsWith('.txt'))) {
      throw new Error('Unexpected policy text archive member');
    }
    const target = path.join(root, name);
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, execFileSync('tar', ['-xOzf', archive, '--', name], { maxBuffer: 16 * 1024 * 1024 }));
  }
  return readPolicyTexts(root);
}

function policyLogical(name) {
  const [, partition, ...rest] = name.split('/');
  return `/${partition === 'platform' ? 'system' : partition}/etc/selinux/${rest.join('/')}`;
}

function textManifest(texts, role) {
  return new Map([...texts].filter(([name]) => name.startsWith(`${role}/`)).map(([name, text]) =>
    [policyLogical(name), { text, bytes: Buffer.byteLength(text), sha256: hash(text) }]));
}

function compactManifest(manifest) {
  return [...manifest].map(([name, { text, sourceInode, ...item }]) => ({ path: name, ...item,
    sourceMetadataSha256: sourceInode ? hash(sourceInode) : null }));
}

async function fetchReferences(evidence) {
  const results = await Promise.allSettled(SOURCE_REFERENCES.map(async reference => {
    const url = `${reference.repository}/+/${reference.revision}/${reference.member}?format=TEXT`;
    const response = await fetch(url, { signal: AbortSignal.timeout(60000) });
    if (!response.ok) throw new Error(`Reference ${reference.id}: HTTP ${response.status}`);
    const bytes = Buffer.from(await response.text(), 'base64');
    if (bytes.length > 1024 * 1024 || hash(bytes) !== reference.sha256) throw new Error(`Pinned source checksum differs: ${reference.id}`);
    fs.writeFileSync(path.join(evidence, `${reference.id}.txt.gz`), gzipSync(bytes));
    const text = bytes.toString('utf8');
    const excerpts = text.split('\n').flatMap((line, index) =>
      /system_ext|compile_args|push_back|sha256|plat_mapping|LoadPolicy\(|SelinuxInitialize\(|security_setenforce|execv\(path|ashmemd|openAshmemdFd|checkBinderAccess|\/dev\/(ashmem|binder)|sys\.use_memfd|F_SEAL_FUTURE_WRITE|\/.*_contexts/.test(line)
        ? [{ line: index + 1, text: line }] : []);
    return { ...reference, url, checksumVerified: true, exactMiuiSourceProven: false, excerpts };
  }));
  for (const result of results) if (result.status === 'rejected') throw result.reason;
  return results.map(result => result.value);
}

function debugfs(image, command) {
  // No -w, mount, chroot, loader, or target execution is used anywhere here.
  return execFileSync('debugfs', ['-R', command, image], { encoding: 'utf8', maxBuffer: 4 * 1024 * 1024, timeout: 60000, stdio: ['ignore', 'pipe', 'pipe'] });
}

function rejectedDebugfsPath(name, reason, operation, code = 'UNSAFE_IMAGE_PATH') {
  const value = typeof name === 'string' ? name : `<${typeof name}>`;
  const diagnostic = { code, operation, reason, pathPreview: value.slice(0, 240),
    pathLength: value.length, pathTruncated: value.length > 240, pathSha256: hash(value) };
  const error = new Error(`${code === 'UNSUPPORTED_IMAGE_BASENAME' ? 'Unsupported image filename' : 'Unsafe image path'}: ${reason}; operation=${operation}; path=${JSON.stringify(diagnostic.pathPreview)}; length=${diagnostic.pathLength}; truncated=${diagnostic.pathTruncated}`);
  Object.assign(error, { code, pathDiagnostic: diagnostic });
  return error;
}

function validateImageBasename(name, operation) {
  // File names obtained from ls -p are data, never debugfs syntax. Keep this
  // allowlist separate from quoting; quotes do not authorize an unsafe name.
  if (typeof name !== 'string' || !/^[A-Za-z0-9_.+@=-]+$/.test(name)
    || name === '.' || name === '..' || name.length > 255) {
    throw rejectedDebugfsPath(name, 'basename must be 1..255 safe ASCII characters, excluding dot entries', operation, 'UNSUPPORTED_IMAGE_BASENAME');
  }
}

export function quoteDebugfsImagePath(name, { allowRoot = false, operation = 'image-member' } = {}) {
  if (typeof name !== 'string' || !name.startsWith('/') || name.length > 4096) {
    throw rejectedDebugfsPath(name, 'expected bounded absolute image path', operation);
  }
  if (name === '/') {
    if (allowRoot) return '"/"';
    throw rejectedDebugfsPath(name, 'image root is allowed only for directory listing', operation);
  }
  const components = name.slice(1).split('/');
  if (components.some(component => !component || component === '.' || component === '..')) {
    throw rejectedDebugfsPath(name, 'empty, dot and traversal components are forbidden', operation);
  }
  for (const component of components) {
    try { validateImageBasename(component, operation); }
    catch { throw rejectedDebugfsPath(name, 'image path contains unsupported basename characters or length', operation); }
  }
  // This is debugfs's -R argument grammar. execFileSync passes it directly,
  // without a shell; the whitelist excludes quotes, escapes and metacharacters.
  return `"${name}"`;
}

export function quoteDebugfsOutputPath(target, work, operation = 'host-output') {
  const quoted = quoteDebugfsImagePath(target, { operation });
  quoteDebugfsImagePath(work, { operation });
  const relative = path.relative(work, target);
  if (!relative || relative.startsWith(`..${path.sep}`) || relative === '..' || path.isAbsolute(relative)) {
    throw rejectedDebugfsPath(target, 'host output must stay inside this audit temporary directory', operation, 'UNSAFE_DEBUGFS_OUTPUT');
  }
  const rootStat = fs.lstatSync(work, { throwIfNoEntry: false });
  if (!rootStat?.isDirectory() || rootStat.isSymbolicLink()) {
    throw rejectedDebugfsPath(work, 'host output root must be an existing regular directory', operation, 'UNSAFE_DEBUGFS_OUTPUT');
  }
  let current = work;
  const components = relative.split(path.sep);
  for (const [index, component] of components.entries()) {
    current = path.join(current, component);
    const stat = fs.lstatSync(current, { throwIfNoEntry: false });
    const last = index === components.length - 1;
    if ((!last && !stat?.isDirectory()) || stat?.isSymbolicLink() || (last && stat && !stat.isFile())) {
      throw rejectedDebugfsPath(target, 'host output cannot traverse links, missing parents or special files', operation, 'UNSAFE_DEBUGFS_OUTPUT');
    }
  }
  return quoted;
}

export function debugfsReadRequest(operation, member, { output, work, attribute } = {}) {
  if (!['list', 'stat', 'dump', 'xattr'].includes(operation)) throw new Error('Unsupported read-only debugfs operation');
  const quoted = quoteDebugfsImagePath(member, { allowRoot: operation === 'list', operation });
  if (operation === 'list') return `ls -p ${quoted}`;
  if (operation === 'stat') return `stat ${quoted}`;
  const destination = quoteDebugfsOutputPath(output, work, operation);
  if (operation === 'dump') return `dump ${quoted} ${destination}`;
  if (!['security.selinux', 'security.capability'].includes(attribute)) throw new Error('Unsupported read-only security xattr');
  return `ea_get -f ${destination} ${quoted} ${attribute}`;
}

function regularMetadata(image, member) {
  const metadata = debugfs(image, debugfsReadRequest('stat', member));
  return /Inode:\s+\d+\s+Type:\s+regular\b/.test(metadata) ? metadata : null;
}

function dumpFile(image, member, target, work) {
  const request = debugfsReadRequest('dump', member, { output: target, work });
  const metadata = regularMetadata(image, member);
  if (!metadata) return null;
  if (fs.existsSync(target)) fs.unlinkSync(target);
  debugfs(image, request);
  if (!fs.lstatSync(target).isFile()) throw new Error('Image dump did not produce a regular file');
  return metadata;
}

function imageSecurityMetadata(image, member, work) {
  const attributes = {};
  for (const name of ['security.selinux', 'security.capability']) {
    const target = path.join(work, 'security-xattr-input');
    const request = debugfsReadRequest('xattr', member, { output: target, work, attribute: name });
    if (fs.existsSync(target)) fs.unlinkSync(target);
    debugfs(image, request);
    if (!fs.existsSync(target)) { attributes[name] = { observed: false }; continue; }
    const bytes = fs.readFileSync(target);
    if (bytes.length > 512) throw new Error('Unexpectedly large security xattr');
    attributes[name] = { observed: bytes.length > 0, bytes: bytes.length, hex: bytes.toString('hex') };
    if (name === 'security.selinux' && bytes.length) {
      const value = bytes.toString('utf8').replace(/\0$/, '');
      if (!/^u:object_r:[A-Za-z0-9_]+:s0(?:[:A-Za-z0-9_,.-]*)?$/.test(value)) throw new Error('Unexpected source SELinux xattr');
      attributes[name].label = value;
    }
  }
  return { attributes, labelsModified: false, capabilitySemanticsEvaluated: false };
}

function listTree(image, directory, omitted, depth = 0) {
  if (depth > 12) throw new Error('Image directory recursion limit');
  const entries = parseDebugfsListing(debugfs(image, debugfsReadRequest('list', directory || '/')));
  return entries.flatMap(entry => {
    const member = `${directory}/${entry.name}`;
    if (entry.type === 0x4000) return listTree(image, member, omitted, depth + 1);
    if (entry.type !== 0x8000) { omitted.push({ path: member, reason: 'symlink-or-special-file-not-followed', mode: entry.mode }); return []; }
    return [{ ...entry, member }];
  });
}

function inspectNative(filename, logical, metadata, evidence) {
  const bytes = fs.readFileSync(filename);
  const identity = { path: logical, bytes: bytes.length, sha256: hash(bytes), sourceInode: metadata };
  if (bytes.subarray(0, 4).toString('hex') !== '7f454c46') {
    if (bytes.length > 256 * 1024) throw new Error('Oversized non-ELF service file');
    return { ...identity, format: bytes.subarray(0, 2).toString() === '#!' ? 'script' : 'other',
      text: bytes.toString('utf8'), executed: false };
  }
  if (bytes.length < 20 || bytes[5] !== 1 || ![1, 2].includes(bytes[4])) throw new Error('Unsupported target ELF');
  const machine = bytes.readUInt16LE(18);
  if (![[1, 40], [2, 183]].some(([elfClass, elfMachine]) => bytes[4] === elfClass && machine === elfMachine)) throw new Error('Target ELF ABI differs');
  const output = execFileSync('readelf', ['--wide', '--dynamic', '--dyn-syms', '--notes', filename], { encoding: 'utf8', maxBuffer: 16 * 1024 * 1024, timeout: 60000 });
  const parsed = parseReadelf(output);
  const evidenceName = `${hash(logical).slice(0, 16)}-${path.basename(logical)}-readelf.txt.gz`;
  fs.writeFileSync(path.join(evidence, evidenceName), gzipSync(output));
  return { ...identity, format: 'ELF', abi: `${bytes[4] === 2 ? 'ELF64' : 'ELF32'}-machine${machine}`,
    soname: parsed.soname ?? null, needed: parsed.needed, symbolParser: 2,
    importsOfInterest: parsed.imports.filter(name => /ashmem|memfd|open|ioctl|cap|uid|[Bb]inder|Service/.test(name)).slice(0, 64),
    versionedImportsOfInterest: parsed.versionedImports.filter(item => /ashmem|memfd|open|ioctl|cap|uid|[Bb]inder|Service/.test(item.name)).slice(0, 64),
    exportsOfInterest: parsed.exports.filter(name => /ashmem|memfd|[Bb]inder|Service/.test(name)).slice(0, 64),
    versionedExportsOfInterest: parsed.versionedExports.filter(item => /ashmem|memfd|[Bb]inder|Service/.test(item.name)).slice(0, 64),
    strings: relevantBinaryStrings(bytes), readelfEvidence: evidenceName,
    transitiveDependenciesValidated: false, binaryControlFlowProven: false, executed: false };
}

function inspectApk(filename, logical, metadata, evidence) {
  const parsed = spawnSync('aapt', ['dump', 'xmltree', filename, 'AndroidManifest.xml'], { encoding: 'utf8', maxBuffer: 16 * 1024 * 1024, timeout: 60000 });
  if (parsed.error) throw parsed.error;
  if (parsed.status !== 0) return { scanned: false, failure: { path: logical, exit: parsed.status, diagnostic: String(parsed.stderr).slice(0, 512) } };
  const manifest = parseApkManifest(parsed.stdout);
  if (!manifest.packageName) return { scanned: false, failure: { path: logical, diagnostic: 'No manifest package parsed' } };
  // Scan all manifests; inspect DEX only for source-linked data/UCE packages.
  const selected = /(?:\.dataservices|\buce\b|UceService|qualcomm.*(?:cne|data)|quicinc.*cne)/i.test(parsed.stdout)
    || /(?:cne|dataservice|uce)/i.test(path.basename(logical));
  if (!selected) return { scanned: true, selected: null };
  const evidenceName = `${hash(logical).slice(0, 16)}-manifest.txt.gz`;
  fs.writeFileSync(path.join(evidence, evidenceName), gzipSync(parsed.stdout));
  const members = execFileSync('unzip', ['-Z1', filename], { encoding: 'utf8', maxBuffer: 4 * 1024 * 1024 }).trim().split('\n');
  const dex = [];
  for (const member of members.filter(name => /^classes\d*\.dex$/.test(name))) {
    const bytes = execFileSync('unzip', ['-p', filename, member], { maxBuffer: 128 * 1024 * 1024, timeout: 60000 });
    dex.push({ member, bytes: bytes.length, sha256: hash(bytes), strings: relevantBinaryStrings(bytes) });
  }
  return { scanned: true, selected: { path: logical, sourceInode: metadata, sha256: hash(fs.readFileSync(filename)),
    ...manifest, manifestEvidence: evidenceName, dex, nativeLibraryMembers: members.filter(name => /^lib\/[^/]+\/[^/]+\.so$/.test(name)),
    selectionReason: 'Manifest or filename contains a data/UCE candidate marker; this is not a proven UCE provider.', executed: false } };
}

function collectPartition(image, physicalRoot, logicalRoot, role, state, work, evidence) {
  const context = { role, physicalRoot: physicalRoot || '/', logicalRoot, imageBasename: path.basename(image) };
  fs.appendFileSync(path.join(evidence, 'partition-progress.jsonl'), `${JSON.stringify({ ...context, stage: 'started' })}\n`);
  try {
    collectPartitionFiles(image, physicalRoot, logicalRoot, role, state, work, evidence);
    fs.appendFileSync(path.join(evidence, 'partition-progress.jsonl'), `${JSON.stringify({ ...context, stage: 'completed' })}\n`);
  } catch (error) {
    error.auditContext = context;
    fs.writeFileSync(path.join(evidence, 'partition-failure.json'), JSON.stringify({ ...context,
      error: boundedAuditError(error), incomplete: true, ...gates() }, null, 2));
    throw error;
  }
}

function collectPartitionFiles(image, physicalRoot, logicalRoot, role, state, work, evidence) {
  const omitted = [];
  const logical = member => `${logicalRoot}${member.slice(physicalRoot.length)}`;
  const temp = path.join(work, 'file-input');
  const configuration = [];
  for (const subdir of ['etc/init', 'etc/selinux']) {
    for (const entry of listTree(image, `${physicalRoot}/${subdir}`, omitted)) {
      const name = logical(entry.member);
      if (!/\.(?:rc|cil|txt|sha256)$/.test(name) && !name.endsWith('_contexts') && !name.endsWith('/precompiled_sepolicy')) continue;
      const metadata = dumpFile(image, entry.member, temp, work);
      if (!metadata) throw new Error('Configuration file stopped being regular');
      const bytes = fs.readFileSync(temp);
      const binary = name.endsWith('/precompiled_sepolicy');
      state.manifests[role].set(name, { bytes: bytes.length, sha256: hash(bytes), sourceInode: metadata,
        ...(!binary && { text: bytes.toString('utf8') }) });
      if (name.endsWith('.rc')) {
        const item = { path: name, text: bytes.toString('utf8'), sha256: hash(bytes) };
        saveInitEvidence(item.text, item.path, role, evidence);
        configuration.push(item);
      }
    }
  }
  // Legacy init fragments can live at the image root rather than etc/init.
  for (const entry of parseDebugfsListing(debugfs(image, debugfsReadRequest('list', physicalRoot || '/')))
    .filter(entry => entry.type === 0x8000 && /^init(?:\.[A-Za-z0-9_-]+)*\.rc$/.test(entry.name))) {
    const member = `${physicalRoot}/${entry.name}`;
    dumpFile(image, member, temp, work);
    const bytes = fs.readFileSync(temp);
    const item = { path: logical(member), text: bytes.toString('utf8'), sha256: hash(bytes) };
    saveInitEvidence(item.text, item.path, role, evidence);
    configuration.push(item);
  }
  const parsed = configuration.map(item => parseInitWithEvidence(item.text, item.path, role, evidence));
  state.configurations.push(...parsed);
  fs.appendFileSync(path.join(evidence, 'partition-progress.jsonl'), `${JSON.stringify({ role, logicalRoot,
    stage: 'init-parsed', configurationFiles: configuration.length })}\n`);
  const needed = new Set(['bin/init', 'bin/vpsservice', 'bin/perfservice', 'bin/ashmemd', 'bin/install-recovery.sh', 'bin/cnd',
    'bin/installd', 'bin/vold', 'bin/app_process32', 'bin/app_process64']);
  for (const item of parsed) {
    for (const service of item.parsed.services.filter(service => /vpsservice|perfservice|ashmemd|install[-_]recovery/.test(service.name + ' ' + service.command.join(' ')))) {
      for (const argument of service.command.filter(argument => argument.startsWith(`${logicalRoot}/`))) needed.add(argument.slice(logicalRoot.length + 1));
    }
  }
  for (const lib of ['lib', 'lib64']) for (const subdir of ['', '/vndk', '/vndk-29', '/vndk-30']) {
    needed.add(`${lib}${subdir}/libcutils.so`); needed.add(`${lib}${subdir}/libashmemd_client.so`);
    if (!subdir) needed.add(`${lib}/libselinux.so`);
  }
  for (const relative of needed) {
    const member = `${physicalRoot}/${relative}`, name = `${logicalRoot}/${relative}`;
    const metadata = dumpFile(image, member, temp, work);
    if (metadata) state.binaries.push({ role, ...inspectNative(temp, `${role}:${name}`, metadata, evidence), logicalPath: name,
      sourceSecurity: imageSecurityMetadata(image, member, work) });
    else state.binaryCandidatesNotInspected.push({ role, path: name, reason: 'Not found as a regular file; absence is not proof of unused implementation.' });
  }
  for (const appdir of ['app', 'priv-app']) {
    for (const entry of listTree(image, `${physicalRoot}/${appdir}`, omitted).filter(entry => entry.member.endsWith('.apk'))) {
      if (entry.size > 512 * 1024 * 1024) {
        state.apkFailures.push({ role, path: logical(entry.member), diagnostic: 'APK exceeds 512 MiB inspection bound' }); continue;
      }
      const metadata = dumpFile(image, entry.member, temp, work);
      if (!metadata) throw new Error('APK stopped being regular');
      const result = inspectApk(temp, `${role}:${logical(entry.member)}`, metadata, evidence);
      state.apksScanned += Number(result.scanned);
      if (result.failure) state.apkFailures.push({ role, ...result.failure });
      if (result.selected) state.packages.push({ role, ...result.selected, sourceSecurity: imageSecurityMetadata(image, entry.member, work) });
    }
  }
  state.omittedImageEntries.push(...omitted.map(item => ({ role, partition: logicalRoot, ...item })));
  state.scannedPartitions.push({ role, logicalRoot, configurationFiles: configuration.length, apkRoots: ['app', 'priv-app'] });
}

function strictCompile(root, inputs, name, work, evidence) {
  const output = path.join(work, `${name}.policy`);
  const flags = ['-m', '-M', 'true', '-G', '-c', '30'];
  const result = spawnSync('secilc', [...flags, '-o', output, '-f', '/dev/null', ...inputs.map(input => path.join(root, input))],
    { encoding: 'utf8', maxBuffer: 4 * 1024 * 1024, timeout: 120000 });
  if (result.error) throw result.error;
  if (result.signal) throw new Error(`Policy compiler terminated: ${result.signal}`);
  const log = `${result.stdout ?? ''}${result.stderr ?? ''}`.split(work).join('<policy-service-work>');
  fs.writeFileSync(path.join(evidence, `${name}-strict.txt`), log);
  const conflicts = [];
  for (const block of log.split(/(?=neverallow check failed at )/).filter(block => block.startsWith('neverallow check failed at '))) {
    const neverallow = block.split('\n').find(line => /^\s*\(neverallow\s/.test(line))?.trim();
    const allow = block.split('\n').find(line => /^\s*\(allow\s/.test(line))?.trim();
    if (!neverallow || !allow) throw new Error('Unrecognized strict neverallow diagnostic');
    conflicts.push({ neverallow, allow });
  }
  if (fs.existsSync(output)) fs.unlinkSync(output);
  return { name, flags, inputs, compiled: result.status === 0, exit: result.status,
    neverallowDisabled: false, conflicts, logEvidence: `${name}-strict.txt`, devicePolicyLoaded: false };
}

function runStrictControls(texts, platform, history, policyRoot, work, evidence) {
  for (const name of platform.selectedStockInputs) if (!texts.has(name)) throw new Error(`Missing original stock input: ${name}`);
  const candidate = donorPolicyCandidate(texts.get('donor/platform/plat_sepolicy.cil'), platform.selectedStockInputs.map(name => texts.get(name)));
  const generated = 'audit-unchanged-donor.cil';
  fs.writeFileSync(path.join(policyRoot, generated), candidate.cil);
  fs.writeFileSync(path.join(evidence, generated), candidate.cil);
  const baseline = strictCompile(policyRoot, platform.selectedStockInputs, 'stock-full', work, evidence);
  const unchanged = strictCompile(policyRoot, [...platform.selectedStockInputs, generated], 'unchanged-candidate', work, evidence);
  if (!baseline.compiled || unchanged.compiled || unchanged.conflicts.length !== history.neverallowConflictChecks
    || new Set(unchanged.conflicts.map(item => item.allow)).size !== history.conflictingCandidateAllows
    || history.conflicts.some(item => !unchanged.conflicts.some(current => current.allow === item.allow && current.neverallow === item.neverallow))) {
    throw new Error('Strict controls no longer reproduce the fixed stock success and 16/8 candidate failure');
  }
  const negativeName = 'audit-registration-negative.cil';
  fs.writeFileSync(path.join(policyRoot, negativeName), '(type vayu_a10_registration_negative)\n'
    + '(roletype object_r vayu_a10_registration_negative)\n'
    + '(typeattributeset domain (vayu_a10_registration_negative))\n'
    + '(allow vayu_a10_registration_negative vendor_vps_service (service_manager (add)))\n');
  const negative = strictCompile(policyRoot, [...platform.selectedStockInputs, negativeName], 'registration-negative', work, evidence);
  if (negative.compiled || !negative.conflicts.some(item => item.allow.includes('vayu_a10_registration_negative vendor_vps_service'))) {
    throw new Error('Strict negative control did not reject service registration via the expected neverallow');
  }
  const manifest = textManifest(texts, 'vayu');
  const selection = modelPolicyLoad(manifest, 'a10', { vendorMappingVersionFromReport: platform.vendorMappingVersion });
  const paths = new Map([...texts.keys()].filter(name => name.startsWith('vayu/')).map(name => [policyLogical(name), name]));
  const qInputs = selection.fallback.orderedCilInputs.map(name => paths.get(name));
  if (qInputs.some(name => !name)) throw new Error('Cannot construct the Q loader input selection');
  const qSelection = strictCompile(policyRoot, qInputs, 'stock-with-a10-selection', work, evidence);
  return { executed: true, compiler: execFileSync('dpkg-query', ['-W', '-f=${Package} ${Version}\n', 'secilc'], { encoding: 'utf8' }).trim(),
    stock: baseline, unchangedCandidate: unchanged, registrationNegative: negative, stockWithA10Selection: qSelection,
    candidatePolicyChanged: false, adaptationCandidateBuilt: false, strictSuccessProvesServiceFunction: false };
}

function serviceEvidence(configurations) {
  const relevant = /vpsservice|perfservice|ashmemd|install[-_]recovery|flash_recovery|\.dataservices|\buce\b/i;
  const services = configurations.flatMap(configuration => configuration.parsed.services.filter(service =>
    relevant.test(service.name + ' ' + service.command.join(' '))).map(service => ({ role: configuration.role, ...service })));
  const names = new Set(services.map(service => service.name));
  const actions = configurations.flatMap(configuration => configuration.parsed.actions.flatMap(action => {
    const commands = action.commands.filter(command => relevant.test(command.fields.join(' '))
      || command.fields.some(field => names.has(field)));
    return commands.length ? [{ role: configuration.role, filename: action.filename, line: action.line, trigger: action.trigger, commands }] : [];
  }));
  return { services, actions, configurationFilesParsed: configurations.length,
    sourceIndexEvidence: 'init-source-index.jsonl', tokenizerReference: 'a10-tokenizer',
    imports: configurations.flatMap(configuration => configuration.parsed.imports.map(item => ({ role: configuration.role, ...item }))),
    effectiveServiceOrderProven: false, triggersEvaluated: false };
}

function loadScenarios(manifests, textOnly) {
  const mixed = new Map([...manifests.donor].filter(([name]) => !name.startsWith('/vendor/') && !name.startsWith('/odm/')));
  for (const [name, value] of manifests.base) if (name.startsWith('/vendor/') || name.startsWith('/odm/')) mixed.set(name, value);
  return [
    { name: 'stock-vayu-with-a11-reference', manifest: manifests.base, generation: 'a11' },
    { name: 'stock-vayu-with-a10-reference', manifest: manifests.base, generation: 'a10' },
    { name: 'donor-system-product-with-vayu-vendor-odm', manifest: mixed, generation: 'a10' },
  ].map(({ manifest, generation, name }) => ({ name, ...modelPolicyLoad(manifest, generation,
    textOnly ? { vendorMappingVersionFromReport: '30.0' } : {}),
    optionalPairHashReferenceComparison: { ...modelPrecompiledHashes(manifest, 'a12'),
      comparisonOnly: true, selectedRomUsesThisImplementation: false, loaderOrPolicyPatched: false },
    textArchiveOnly: textOnly, precompiledHashInventoryComplete: !textOnly,
    externalDonorCompatAutomaticallyLoaded: false }));
}

function writeReport(report, out, evidence) {
  fs.mkdirSync(out, { recursive: true });
  let json = JSON.stringify(report, null, 2);
  if (evidence) fs.writeFileSync(path.join(evidence, 'full-audit.json.gz'), gzipSync(json));
  if (Buffer.byteLength(json) > 1024 * 1024 && evidence) {
    report = { ...report, fullReportEvidence: 'full-audit.json.gz', detailsMovedToSeparateArtifact: true,
      binaries: report.binaries.map(({ sourceInode, importsOfInterest, versionedImportsOfInterest, exportsOfInterest, versionedExportsOfInterest, strings, ...item }) => ({
        ...item, sourceMetadataSha256: hash(sourceInode), strings: { ...strings, matches: strings?.matches.slice(0, 8), smallReportCapped: true },
      })),
      apkAudit: { ...report.apkAudit, candidatePackages: report.apkAudit.candidatePackages.map(({ sourceInode, attributes, dex, ...item }) => ({
        ...item, sourceMetadataSha256: hash(sourceInode), dex: dex.map(({ strings, ...entry }) => ({ ...entry,
          strings: { totalMatches: strings.totalMatches, controlFlowProven: false } })),
      })) },
    };
    json = JSON.stringify(report, null, 2);
  }
  if (Buffer.byteLength(json) > 1024 * 1024) throw new Error('Report exceeds 1 MiB; inspect the separate evidence artifact');
  fs.writeFileSync(path.join(out, 'policy-service-audit.json'), json);
  const summary = '# Policy service and loader audit\n\n'
    + `Mode: ${report.mode}. Historical evidence remains 5,350 neverallows, 16 failed checks and eight conflicting added allows.\n\n`
    + `Strict controls executed in this run: ${report.strictControls.executed}. Native files inspected: ${report.binaries?.length ?? 0}; APK manifests read: ${report.apkAudit?.scanned ?? 0}. No ROM executable or init was run.\n\n`
    + 'Three registration conflicts need an implementation/domain assignment audit; three ashmem conflicts need a shared-memory/client implementation plan; two recovery capability conflicts need target ownership/helper review. No allow or neverallow was removed.\n\n'
    + 'The pinned Android 10 loader omits system_ext CIL and its hash check. Its libselinux context discovery also requires review. A successful full stock host compile does not validate this boot selection.\n\n'
    + report.adaptationObligations.map(item => `- ${item.group}: ${item.action}`).join('\n')
    + '\n\nNo adaptation is claimed solved. Policy loading, service functionality, packaging, flash, safe boot and device tests remain unvalidated; all corresponding gates are false. Read JSON and separate static evidence even if this audit job succeeds.\n';
  fs.writeFileSync(path.join(out, 'summary.md'), summary);
  console.log(summary);
}

function gates() {
  return { adaptationSolved: false, assemblyEligible: false, runtimeValidated: false, installedInRom: false,
    devicePolicyLoaded: false, policyLoadValidated: false, serviceFunctionValidated: false,
    readyToPackage: false, readyToFlash: false, safeBootPathValidated: false, deviceBootTested: false,
    phonePartitionsWritten: false, currentPhoneSelinuxChanged: false, initExecuted: false, romCodeExecuted: false };
}

function boundedAuditError(error) {
  return { name: String(error.name ?? 'Error').slice(0, 120), code: String(error.code ?? 'AUDIT_ERROR').slice(0, 120),
    message: String(error.message ?? error).slice(0, 4096),
    ...(error.pathDiagnostic && { pathDiagnostic: error.pathDiagnostic }),
    ...(error.auditContext && { context: error.auditContext }),
    ...(error.filename && { init: { filename: error.filename, line: error.line, column: error.column,
      fragment: error.fragment, fragmentTruncated: error.fragmentTruncated } }),
  };
}

export function writePolicyServiceFailure(error, out, evidence) {
  fs.mkdirSync(out, { recursive: true });
  const available = name => Boolean(evidence && fs.existsSync(path.join(evidence, name)));
  const report = { schema: 1, status: 'failed-incomplete-audit', run: process.env.GITHUB_RUN_ID ?? null,
    error: boundedAuditError(error), currentRunCompleted: false,
    historicalNeverallowExpected: { sourceRun: '47925278802', neverallowStatementsInStock: 5350,
      neverallowConflictChecks: 16, conflictingCandidateAllows: 8 },
    historicalCountsAreNotACompletedCurrentAudit: true,
    preservedEvidence: { artifact: 'vayu-a10-policy-service-static-evidence',
      initSourceIndex: available('init-source-index.jsonl') ? 'init-source-index.jsonl' : null,
      partitionProgress: available('partition-progress.jsonl') ? 'partition-progress.jsonl' : null,
      partitionFailure: available('partition-failure.json') ? 'partition-failure.json' : null,
      strictControls: available('strict-controls.json') ? 'strict-controls.json' : null }, ...gates() };
  const json = JSON.stringify(report, null, 2);
  if (Buffer.byteLength(json) > 32 * 1024) throw new Error('Failure report exceeds bounded diagnostic limit');
  fs.writeFileSync(path.join(out, 'error.json'), json);
  fs.writeFileSync(path.join(out, 'error.txt'), String(error.stack ?? error.message ?? error).slice(0, 12288));
  fs.writeFileSync(path.join(out, 'summary.md'), '# Policy service audit failed\n\n'
    + 'The current audit is incomplete. Historical evidence remains 5,350 neverallows / 16 conflicts / eight allows; it is not a completed result of this run.\n\n'
    + `Diagnostic: ${JSON.stringify(report.error.message)}\n\n`
    + 'Read error.json for the bounded rejected path and partition context. Source init and progress already collected remain in the static-evidence artifact. All package, flash, policy-load and device-test gates remain false.\n');
  return report;
}

export function createTextAudit(policyRoot, platform, candidate) {
  const historical = verifyHistory(platform, candidate);
  const texts = readPolicyTexts(policyRoot);
  return { schema: 1, mode: 'local-policy-text-only', run: null, source: platform.source, historical,
    policyTextManifest: [...texts].map(([name, text]) => ({ path: name, bytes: Buffer.byteLength(text), sha256: hash(text) })),
    domainComparisons: compareServiceDomains(texts),
    loaderScenarios: loadScenarios({ donor: textManifest(texts, 'donor'), base: textManifest(texts, 'vayu') }, true),
    android10ContextDiscovery: { stockVayuFiles: modelAndroid10ContextDiscovery(textManifest(texts, 'vayu')),
      donorFiles: modelAndroid10ContextDiscovery(textManifest(texts, 'donor')) },
    strictControls: { executed: false, reason: 'Local mode only parses already available small policy/source reports. Actual secilc controls run on the hosted runner.' },
    sourceReferences: SOURCE_REFERENCES.map(reference => ({ ...reference, checksumVerifiedInThisRun: false, exactMiuiSourceProven: false })),
    adaptationObligations: ADAPTATION_OBLIGATIONS, binaries: [],
    analysisLimits: ['No ROM archive, partition image, APK or native binary is read in local text mode.',
      'Hash/precompiled files were omitted by the historical text collector; the modeled compile branch is not a boot prediction.',
      'If plat_sepolicy_vers.txt is absent from local text inputs, mapping version 30.0 comes from the verified platform report; no file is synthesized.',
      'Direct permission differences omit attribute-derived access and must not be used to delete allows.',
      'Source references identify upstream implementations; MIUI binary control flow remains unproven.'], ...gates() };
}

async function main() {
  const args = process.argv.slice(2);
  if (!args.includes('--text-only')) requireHostedPolicyRunner();
  const option = (name, fallback) => {
    const index = args.indexOf(name);
    if (index < 0) return fallback;
    if (!args[index + 1] || args[index + 1].startsWith('--')) throw new Error(`Missing ${name} value`);
    return path.resolve(args[index + 1]);
  };
  const out = option('--out', path.join(project, 'policy-service-reports'));
  const platform = JSON.parse(fs.readFileSync(option('--platform-report', path.join(project, 'policy-service-input/platform-policy.json')), 'utf8'));
  const candidate = JSON.parse(fs.readFileSync(option('--candidate-report', path.join(project, 'policy-service-candidate-input/policy-candidate.json')), 'utf8'));
  if (args.includes('--text-only')) {
    const root = option('--policy-root');
    if (!root) throw new Error('--text-only requires --policy-root');
    writeReport(createTextAudit(root, platform, candidate), out); return;
  }
  const historical = verifyHistory(platform, candidate);
  const roms = JSON.parse(fs.readFileSync(path.join(project, 'roms.json'), 'utf8'));
  verifySources(roms);
  fs.mkdirSync(out, { recursive: true });
  const evidence = path.join(project, 'policy-service-evidence');
  fs.mkdirSync(evidence, { recursive: true });
  const references = await fetchReferences(evidence);
  const work = fs.mkdtempSync(path.join(tmpdir(), 'vayu-policy-services-'));
  try {
    const policyRoot = path.join(work, 'policy');
    const texts = archivePolicyTexts(path.join(project, 'policy-service-input/policy-text-inputs.tar.gz'), policyRoot);
    const strictControls = runStrictControls(texts, platform, historical, policyRoot, work, evidence);
    fs.writeFileSync(path.join(evidence, 'strict-controls.json'), JSON.stringify(strictControls, null, 2));
    const state = { manifests: { donor: new Map(), base: new Map() }, configurations: [], binaries: [], binaryCandidatesNotInspected: [], packages: [],
      apksScanned: 0, apkFailures: [], omittedImageEntries: [], scannedPartitions: [] };
    const sources = [];
    const key = extractorKey();
    for (const rom of roms) {
      const archive = path.join(project, '.rom-cache/roms', `${rom.md5}.zip`);
      const checksum = await checkChecksum(archive, rom.md5);
      const cached = await readVendorCache(vendorCacheDirectory(path.join(project, '.rom-cache'), rom, key), rom, key);
      if (!cached) throw new Error(`Verified vendor cache required: ${rom.role}`);
      const vendorSha256 = await fileHash(cached.image);
      const members = new Set(execFileSync('unzip', ['-Z1', archive], { encoding: 'utf8', maxBuffer: 4 * 1024 * 1024 }).trim().split('\n'));
      for (const partition of rom.role === 'base' ? ['system', 'system_ext', 'product', 'odm'] : ['system']) {
        const member = [`${partition}.new.dat.br`, `${partition}.new.dat`].find(name => members.has(name));
        if (!member || !members.has(`${partition}.transfer.list`)) throw new Error(`Missing expected partition: ${rom.role}/${partition}`);
        const transfer = execFileSync('unzip', ['-p', archive, `${partition}.transfer.list`], { encoding: 'utf8', maxBuffer: 16 * 1024 * 1024 });
        const image = path.join(work, 'partition.img');
        await extractMember(archive, member, image, transfer);
        const root = partition === 'system' && regularMetadata(image, '/system/build.prop') ? '/system' : '';
        collectPartition(image, root, `/${partition}`, rom.role, state, work, evidence);
        if (rom.role === 'donor') collectPartition(image, `${root}/product`, '/product', rom.role, state, work, evidence);
        fs.unlinkSync(image);
      }
      collectPartition(cached.image, '', '/vendor', rom.role, state, work, evidence);
      if (rom.role === 'base') {
        const boot = execFileSync('unzip', ['-p', archive, 'boot.img'], { maxBuffer: 192 * 1024 * 1024 });
        const header = bootHeader(boot);
        const cpio = gunzipSync(boot.subarray(header.ramdiskOffset, header.ramdiskOffset + header.ramdiskSize), { maxOutputLength: 128 * 1024 * 1024 });
        const entries = cpioEntries(cpio);
        for (const entry of entries.filter(item => (item.mode & 0xf000) === 0x8000 && item.name.endsWith('.rc'))) {
          saveInitEvidence(entry.bytes.toString('utf8'), `ramdisk:/${entry.name}`, 'base', evidence);
        }
        for (const entry of entries) {
          if ((entry.mode & 0xf000) !== 0x8000) continue;
          if (entry.name.endsWith('.rc')) state.configurations.push(
            parseInitWithEvidence(entry.bytes.toString('utf8'), `ramdisk:/${entry.name}`, 'base', evidence));
          if (entry.name === 'init') {
            const target = path.join(work, 'ramdisk-init-input'); fs.writeFileSync(target, entry.bytes);
            state.binaries.push({ role: 'base', logicalPath: 'ramdisk:/init', ...inspectNative(target, 'base:ramdisk:/init',
              `CPIO regular file, mode=${entry.mode.toString(8)}; UID/GID are not parsed by cpioEntries`, evidence) });
          }
        }
      }
      if (await fileHash(archive) !== checksum.sha256 || await fileHash(cached.image) !== vendorSha256) throw new Error('Original ROM cache changed');
      sources.push({ rom, checksum, vendorSha256, originalCachesUnchanged: true });
    }
    // Re-extraction ties the archived provenance and compiler controls to real ROM files.
    const policySourceChecks = [];
    for (const name of [...platform.selectedStockInputs, 'donor/platform/plat_sepolicy.cil']) {
      const role = name.startsWith('vayu/') ? 'base' : 'donor';
      const actual = state.manifests[role].get(policyLogical(name));
      if (!actual || actual.sha256 !== hash(texts.get(name))) throw new Error(`Actual ROM policy differs from archived source: ${name}`);
      policySourceChecks.push({ path: name, sha256: actual.sha256, actualRomBytesMatched: true });
    }
    fs.writeFileSync(path.join(evidence, 'policy-inode-and-omitted-entries.json.gz'), gzipSync(JSON.stringify({
      policyFiles: Object.entries(state.manifests).flatMap(([role, manifest]) => [...manifest].map(([name, { text, ...metadata }]) => ({ role, path: name, ...metadata }))),
      omittedImageEntries: state.omittedImageEntries,
    })));
    const report = { schema: 1, run: process.env.GITHUB_RUN_ID, mode: 'hosted-static-rom-service-audit', source: sources,
      artifactRuns: { platform: process.env.POLICY_SERVICE_PLATFORM_RUN, candidate: process.env.POLICY_SERVICE_CANDIDATE_RUN },
      historical, strictControls, policySourceChecks, sourceReferences: references,
      policyManifest: { donor: compactManifest(state.manifests.donor), base: compactManifest(state.manifests.base) },
      domainComparisons: compareServiceDomains(texts), serviceConfiguration: serviceEvidence(state.configurations),
      loaderScenarios: loadScenarios(state.manifests, false), binaries: state.binaries,
      binaryCandidatesNotInspected: state.binaryCandidatesNotInspected,
      android10ContextDiscovery: { stockVayuFiles: modelAndroid10ContextDiscovery(state.manifests.base),
        donorFiles: modelAndroid10ContextDiscovery(state.manifests.donor) },
      apkAudit: { scanned: state.apksScanned, failures: state.apkFailures, manifestCoverageCompleteForScannedRoots: state.apkFailures.length === 0,
        candidatePackages: state.packages, dexInspectionLimitedToCandidatePackages: true, allUceProvidersIdentified: false },
      scannedPartitions: state.scannedPartitions, omittedImageEntryCount: state.omittedImageEntries.length,
      omittedImageEntries: state.omittedImageEntries.slice(0, 128), fullOmissionsEvidence: 'policy-inode-and-omitted-entries.json.gz',
      adaptationObligations: ADAPTATION_OBLIGATIONS, adaptationCandidateBuilt: false,
      tools: { debugfs: spawnSync('debugfs', ['-V'], { encoding: 'utf8' }).stderr.trim(),
        readelf: execFileSync('readelf', ['--version'], { encoding: 'utf8' }).split('\n')[0], aapt: execFileSync('aapt', ['version'], { encoding: 'utf8' }).trim() },
      analysisLimits: ['Upstream source checksums are pinned; no reproducible-build identity with MIUI binaries is established.',
        'ELF strings, symbols, DEX strings and init declarations do not prove a call is reached or a service registers successfully.',
        'APK manifest coverage is scoped to scanned app/priv-app roots; DEX markers are filtered candidates, not an exhaustive provider or caller proof.',
        'Symlinks are recorded and never followed into the host; dynamic imports, properties, init overrides and effective service order are unresolved.',
        'Direct policy comparisons omit attribute-derived permissions, label-selection precedence and constraints.',
        'No target init, loader, service, recovery script, kernel or device partition was executed or written.'], ...gates() };
    writeReport(report, out, evidence);
  } finally { fs.rmSync(work, { recursive: true, force: true }); }
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  main().catch(error => {
    const index = process.argv.indexOf('--out');
    const out = index >= 0 && process.argv[index + 1] ? path.resolve(process.argv[index + 1]) : path.join(project, 'policy-service-reports');
    writePolicyServiceFailure(error, out, path.join(project, 'policy-service-evidence'));
    console.error(error.stack); process.exitCode = 1;
  });
}
