import * as fs from 'node:fs';
import * as path from 'node:path';
import { createHash } from 'node:crypto';
import { execFileSync, spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { gzipSync } from 'node:zlib';
import { parseCil, donorPolicyCandidate } from './policy-backport.mjs';
import { requireHostedPolicyRunner as requireBaseHostedPolicyRunner, verifyHistory, debugfsReadRequest } from './policy-service-audit.mjs';
import { checkChecksum, fileHash, extractorKey, readVendorCache, vendorCacheDirectory } from './cache.mjs';
import { extractMember } from './native-audit.mjs';
import { collectServiceFileEvidence } from './policy-domain-file-evidence.mjs';

const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
export const PINS = JSON.parse(fs.readFileSync(path.join(project, 'compat/policy-domain-adaptation/pins.json')));
export const APPROVED_LOCAL_TEMP = '/data/data/com.termux/files/usr/tmp/opencode';
export function requireHostedPolicyRunner(env = process.env, platform = process.platform, arch = process.arch) {
  requireBaseHostedPolicyRunner(env, platform);
  if (env.GITHUB_REPOSITORY !== PINS.repository || !/^\d+$/.test(env.GITHUB_RUN_ID ?? '') || arch !== 'x64') {
    throw new Error('Domain inspection requires the selected repository and numeric run on a GitHub-hosted Linux runner with x64 architecture');
  }
}
export const sha256 = value => createHash('sha256').update(value).digest('hex');
const reportOutputs = new WeakSet();
let cliFailureOutput;
let cliCacheIntegrity;
const print = form => Array.isArray(form) ? `(${form.map(print).join(' ')})` : form;
const atoms = form => Array.isArray(form) ? form.flatMap(atoms) : [form];
const sorted = values => [...values].sort();
const union = sets => new Set(sets.flatMap(set => [...set]));
const intersect = (left, right) => new Set([...left].filter(value => right.has(value)));
const difference = (left, right) => new Set([...left].filter(value => !right.has(value)));
const supported = new Set(('role typeattribute roleattribute handleunknown mls policycap sid sidcontext sidorder fsuse genfscon common '
  + 'typealias typealiasactual class mlsconstrain constrain mlsvalidatetrans validatetrans classcommon classorder roletype typeattributeset '
  + 'expandtypeattribute type user userrole userlevel userrange sensitivity sensitivitycategory sensitivityorder category categoryorder '
  + 'neverallow allow allowx dontaudit neverallowx auditallow typetransition typechange typemember rangetransition dontauditx typebounds').split(' '));

export function gates() {
  return { adaptationCandidateBuilt: false, migrationOverlayEmitted: false, strictCandidateEligibility: false,
    assemblyEligible: false, adaptationSolved: false, implementationCompatibilityProven: false,
    runtimeValidated: false, installedInRom: false, devicePolicyLoaded: false, policyLoadValidated: false,
    serviceFunctionValidated: false, readyToPackage: false, readyToFlash: false, safeBootPathValidated: false,
    deviceBootTested: false, phonePartitionsWritten: false, currentPhoneSelinuxChanged: false, initExecuted: false, romCodeExecuted: false };
}

export function prepareLocalReportOutput(destination, approvedRoot = APPROVED_LOCAL_TEMP) {
  const root = path.resolve(approvedRoot);
  if (destination !== undefined && (typeof destination !== 'string' || !path.isAbsolute(destination)
    || path.resolve(destination) !== destination || path.dirname(destination) !== root
    || !/^vayu-policy-domain-adaptation-[A-Za-z0-9_-]{1,100}$/.test(path.basename(destination)))) {
    throw new Error('Text-only output must be a fresh domain report directory directly inside approved local temporary storage');
  }
  const stat = fs.lstatSync(root);
  if (!stat.isDirectory() || stat.isSymbolicLink()) throw new Error('Approved local temporary root must be a regular directory');
  const directory = destination === undefined ? fs.mkdtempSync(path.join(root, 'vayu-policy-domain-adaptation-')) : destination;
  if (destination !== undefined) fs.mkdirSync(directory, { mode: 0o700 }); // EEXIST rejects files, directories and symlinks.
  return authorizeReportDirectory(directory);
}

function authorizeReportDirectory(directory) {
  const stat = fs.lstatSync(directory);
  if (!stat.isDirectory() || stat.isSymbolicLink() || fs.realpathSync(directory) !== path.join(fs.realpathSync(path.dirname(directory)), path.basename(directory))) {
    throw new Error('Report directory cannot be a symlink');
  }
  const context = { directory, device: stat.dev, inode: stat.ino, files: new Map() };
  reportOutputs.add(context); return context;
}

function validateReportDirectory(context) {
  if (!context || !reportOutputs.has(context)) throw new Error('Report output context was not authorized');
  const stat = fs.lstatSync(context.directory);
  if (!stat.isDirectory() || stat.isSymbolicLink() || stat.dev !== context.device || stat.ino !== context.inode) throw new Error('Authorized report directory changed');
}

export function writeBoundedReportFile(context, name, contents) {
  validateReportDirectory(context);
  const maximum = name === 'policy-domain-adaptation.json' ? 512 * 1024 : ['summary.md', 'error.json'].includes(name) ? 32 * 1024 : 0;
  if (!maximum || Buffer.byteLength(contents) > maximum) throw new Error('Report filename or size is outside the authorized bounded output');
  const filename = path.join(context.directory, name), known = context.files.get(name);
  const flags = fs.constants.O_WRONLY | fs.constants.O_NOFOLLOW | (known ? 0 : fs.constants.O_CREAT | fs.constants.O_EXCL);
  const fd = fs.openSync(filename, flags, 0o600);
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile() || (known && (known.device !== stat.dev || known.inode !== stat.ino))) throw new Error('Previously written report file changed');
    if (known) fs.ftruncateSync(fd, 0);
    fs.writeFileSync(fd, contents);
    context.files.set(name, { device: stat.dev, inode: stat.ino });
  } finally { fs.closeSync(fd); }
}

export function createCacheIntegrityTracker(expectedCount = 4) {
  const entries = new Map();
  return {
    register(label, filename, expectedSha256) {
      if (entries.has(label) || !path.isAbsolute(filename) || !/^[0-9a-f]{64}$/.test(expectedSha256)) throw new Error('Invalid or duplicate tracked cache identity');
      entries.set(label, { filename, expectedSha256 });
    },
    async recheck() {
      const results = await Promise.allSettled([...entries].map(async ([label, entry]) => {
        const actualSha256 = await fileHash(entry.filename);
        return { label, expectedSha256: entry.expectedSha256, actualSha256, rechecked: true, unchanged: actualSha256 === entry.expectedSha256 };
      }));
      const checks = results.map((result, index) => result.status === 'fulfilled' ? result.value : {
        label: [...entries.keys()][index], rechecked: false, unchanged: false,
        error: { code: String(result.reason.code ?? 'CACHE_HASH_ERROR').slice(0, 80), message: String(result.reason.message).slice(0, 512) },
      });
      return { expectedInputs: expectedCount, registeredInputs: entries.size, completeInputSetRegistered: entries.size === expectedCount,
        allRegisteredInputsRechecked: checks.length > 0 && checks.every(check => check.rechecked),
        originalCachesUnchanged: entries.size === expectedCount && checks.every(check => check.rechecked && check.unchanged), checks };
    },
  };
}

export async function withCacheIntegrity(tracker, operation, preserveIntegrity) {
  let value, failure;
  try { value = await operation(); } catch (error) { failure = error; }
  const integrity = await tracker.recheck();
  try { await preserveIntegrity(integrity); } catch (error) { failure ??= error; }
  if (!integrity.originalCachesUnchanged) failure ??= new Error('Original cache integrity is changed, incomplete or unverified');
  if (failure) { failure.cacheIntegrity = integrity; throw failure; }
  return { value, integrity };
}

// This is a finite type-enforcement model, not a kernel access decision. MLS,
// role/identity constraints, DAC, capabilities, seccomp and reached binary paths
// are retained as obligations rather than silently evaluated as satisfied.
export function policyModel(texts) {
  const records = [...texts].flatMap(([filename, text]) => parseCil(text).map((form, index) => ({
    id: `${filename}#${index + 1}`, filename, formIndex: index + 1, form,
  })));
  for (const { form } of records) if (!supported.has(form[0])) throw new Error(`Unmodeled CIL construct: ${form[0]}`);
  const types = new Set(records.filter(x => x.form[0] === 'type').map(x => x.form[1]));
  const attrs = new Set(records.filter(x => x.form[0] === 'typeattribute').map(x => x.form[1]));
  const aliases = new Map(), definitions = new Map(), memo = new Map();
  for (const { form } of records) {
    if (form[0] === 'typealiasactual') {
      if (aliases.has(form[1]) && aliases.get(form[1]) !== form[2]) throw new Error('Conflicting CIL type alias');
      aliases.set(form[1], form[2]);
    }
    if (form[0] === 'typeattributeset') {
      if (!attrs.has(form[1])) throw new Error(`Undeclared CIL attribute: ${form[1]}`);
      if (!definitions.has(form[1])) definitions.set(form[1], []);
      definitions.get(form[1]).push(form[2]);
    }
  }
  function expand(value, active = new Set()) {
    if (Array.isArray(value)) {
      const [op, ...args] = value;
      if (op === 'all') { if (args.length) throw new Error('Malformed all'); return new Set(types); }
      if (op === 'not') { if (args.length !== 1) throw new Error('Malformed not'); return difference(types, expand(args[0], active)); }
      if (['and', 'or', 'xor'].includes(op)) {
        if (!args.length) throw new Error(`Empty CIL ${op}`);
        const sets = args.map(x => expand(x, active));
        return sets.reduce((left, right) => op === 'and' ? intersect(left, right) : op === 'or' ? union([left, right])
          : union([difference(left, right), difference(right, left)]));
      }
      return union(value.map(x => expand(x, active)));
    }
    if (types.has(value)) return new Set([value]);
    if (memo.has(value)) return memo.get(value);
    if (active.has(value)) throw new Error(`Cyclic CIL attribute/alias: ${value}`);
    const next = new Set(active).add(value);
    let result;
    if (aliases.has(value)) result = expand(aliases.get(value), next);
    else if (attrs.has(value)) result = union((definitions.get(value) ?? []).map(x => expand(x, next)));
    else throw new Error(`Unresolved CIL type/attribute: ${value}`);
    memo.set(value, result); return result;
  }
  // Validate even definitions that are not touched by these two domains.
  for (const name of attrs) expand(name);
  for (const name of aliases.keys()) expand(name);
  const classes = new Map(), commons = new Map();
  for (const { form } of records) {
    if (form[0] === 'class') classes.set(form[1], new Set(form[2]));
    if (form[0] === 'common') commons.set(form[1], new Set(form[2]));
  }
  for (const { form } of records.filter(x => x.form[0] === 'classcommon')) {
    if (!classes.has(form[1]) || !commons.has(form[2])) throw new Error('Unresolved classcommon');
    classes.set(form[1], union([classes.get(form[1]), commons.get(form[2])]));
  }
  function permissions(objectClass, expression) {
    const universe = classes.get(objectClass);
    if (!universe) throw new Error(`Unresolved CIL class: ${objectClass}`);
    function visit(value) {
      if (!Array.isArray(value)) {
        if (!universe.has(value)) throw new Error(`Unknown ${objectClass} permission: ${value}`);
        return new Set([value]);
      }
      const [op, ...args] = value;
      if (op === 'all' && !args.length) return new Set(universe);
      if (op === 'not' && args.length === 1) return difference(universe, visit(args[0]));
      if (['and', 'or', 'xor'].includes(op)) {
        if (!args.length) throw new Error('Empty permission expression');
        return args.map(visit).reduce((a, b) => op === 'and' ? intersect(a, b) : op === 'or' ? union([a, b])
          : union([difference(a, b), difference(b, a)]));
      }
      return union(value.map(visit));
    }
    return visit(expression);
  }
  return { records, types, attrs, aliases, expand, permissions, classes };
}

export function ioctlIntervals(expression) {
  const numeric = value => {
    if (typeof value !== 'string' || !/^(?:0x[0-9a-fA-F]+|[0-9]+)$/.test(value)) throw new Error('Unsupported ioctl expression');
    const number = Number(value);
    if (!Number.isSafeInteger(number) || number < 0 || number > 65535) throw new Error('Out-of-range ioctl');
    return number;
  };
  const intervals = [];
  function visit(value) {
    if (!Array.isArray(value)) { const n = numeric(value); intervals.push([n, n]); return; }
    if (value[0] === 'range') {
      if (value.length !== 3) throw new Error('Malformed ioctl range');
      const from = numeric(value[1]), to = numeric(value[2]);
      if (from > to) throw new Error('Reversed ioctl range');
      intervals.push([from, to]); return;
    }
    value.forEach(visit);
  }
  visit(expression);
  const result = [];
  for (const [from, to] of intervals.sort((a, b) => a[0] - b[0] || a[1] - b[1])) {
    const last = result.at(-1);
    if (last && from <= last[1] + 1) last[1] = Math.max(last[1], to);
    else result.push([from, to]);
  }
  return result;
}

function intervalDifference(left, right) {
  const result = [];
  for (const [from, to] of left) {
    let cursor = from;
    for (const [excludedFrom, excludedTo] of right) {
      if (excludedTo < cursor || excludedFrom > to) continue;
      if (excludedFrom > cursor) result.push([cursor, excludedFrom - 1]);
      cursor = Math.max(cursor, excludedTo + 1);
      if (cursor > to) break;
    }
    if (cursor <= to) result.push([cursor, to]);
  }
  return result;
}

function extendedKeys(node, direction, rename) {
  const result = new Map();
  const baseDirection = direction === 'outbound' ? 'outgoing' : 'incoming';
  const baseIoctl = new Set(node[baseDirection].filter(row => row.permissions.includes('ioctl')).map(row => `${row.peer}:${row.class}`));
  for (const rule of node.allowx) for (const peer of rule[`${direction}Peers`]) {
    if (!baseIoctl.has(`${peer}:${rule.class}`)) continue;
    const key = `${rename(peer)}:${rule.class}:${rule.operation}`;
    if (!result.has(key)) result.set(key, []);
    result.get(key).push(...rule.intervals);
  }
  for (const [key, ranges] of result) result.set(key, ioctlIntervals(ranges.map(([from, to]) => ['range', String(from), String(to)])));
  return result;
}

export function effectiveObligations(model, focusNames) {
  const focus = new Set(focusNames);
  for (const name of focus) if (!model.types.has(name)) throw new Error(`Missing focus type: ${name}`);
  const nodes = Object.fromEntries([...focus].map(name => [name, {
    outgoing: new Map(), incoming: new Map(), allowx: [], restrictions: [], diagnosticRules: [], transitions: [],
    attributes: sorted([...model.attrs].filter(attr => model.expand(attr).has(name))), roleRules: [],
  }]));
  const relevant = new Map();
  function recordRule(record) {
    relevant.set(record.id, { id: record.id, filename: record.filename, formIndex: record.formIndex, cil: print(record.form) });
  }
  function edge(map, peer, objectClass, permissions, id) {
    const key = `${peer}:${objectClass}`;
    if (!map.has(key)) map.set(key, { peer, class: objectClass, permissions: new Set(), rules: new Set() });
    const row = map.get(key);
    for (const permission of permissions) row.permissions.add(permission);
    row.rules.add(id);
  }
  for (const record of model.records) {
    const f = record.form, kind = f[0];
    if (['allow', 'neverallow', 'auditallow', 'dontaudit', 'allowx', 'neverallowx', 'dontauditx'].includes(kind)) {
      const sources = model.expand(f[1]);
      const self = f[2] === 'self', targets = self ? sources : model.expand(f[2]);
      const relevantFocus = [...focus].filter(name => sources.has(name) || targets.has(name));
      if (!relevantFocus.length) continue;
      recordRule(record);
      if (!Array.isArray(f[3])) throw new Error('Unmodeled class/permission reference');
      const extended = kind.endsWith('x');
      if (extended && f[3][0] !== 'ioctl') throw new Error('Unmodeled extended permission operation');
      const objectClass = f[3][extended ? 1 : 0];
      const permissions = extended ? null : model.permissions(objectClass, f[3][1]);
      if (!model.classes.has(objectClass)) throw new Error('Unknown extended permission class');
      for (const name of relevantFocus) {
        const node = nodes[name];
        const outbound = sources.has(name), inbound = targets.has(name);
        if (kind === 'allow') {
          if (outbound) for (const peer of self ? [name] : targets) edge(node.outgoing, peer, objectClass, permissions, record.id);
          if (inbound) for (const peer of self ? [name] : sources) edge(node.incoming, peer, objectClass, permissions, record.id);
        } else if (kind === 'allowx') {
          node.allowx.push({ rule: record.id, outbound, inbound, class: objectClass, operation: 'ioctl',
            intervals: ioctlIntervals(f[3][2]), outboundPeers: outbound ? sorted(self ? [name] : targets) : [],
            inboundPeers: inbound ? sorted(self ? [name] : sources) : [] });
        } else if (kind.startsWith('neverallow')) node.restrictions.push({ rule: record.id, outbound, inbound });
        else node.diagnosticRules.push({ rule: record.id, kind, grantsAccess: false });
      }
    } else if (['typetransition', 'typechange', 'typemember', 'rangetransition'].includes(kind)) {
      const sources = model.expand(f[1]), targets = model.expand(f[2]);
      const result = kind === 'rangetransition' ? null : [...model.expand(f.at(-1))];
      for (const name of focus) if (sources.has(name) || targets.has(name) || result?.includes(name)) {
        recordRule(record);
        nodes[name].transitions.push({ rule: record.id, kind, sources: sorted(sources), targets: sorted(targets),
          class: f[3], filename: f.length === 6 ? f[4] : null, result: result ?? f.at(-1) });
      }
    } else if (kind === 'roletype') {
      for (const name of focus) if (model.expand(f[2]).has(name)) { recordRule(record); nodes[name].roleRules.push(record.id); }
    } else if (kind === 'typebounds' && (focus.has(f[1]) || focus.has(f[2]))) {
      // Bounds require an intersection with the parent policy, not a raw union.
      throw new Error(`Type bounds require a separately reviewed effective-access model: ${print(f)}`);
    }
  }
  for (const node of Object.values(nodes)) {
    for (const direction of ['outgoing', 'incoming']) node[direction] = [...node[direction].values()]
      .map(row => ({ ...row, permissions: sorted(row.permissions), rules: sorted(row.rules) }))
      .sort((a, b) => `${a.peer}:${a.class}`.localeCompare(`${b.peer}:${b.class}`));
  }
  const touchedClasses = new Set(Object.values(nodes).flatMap(node => [...node.outgoing, ...node.incoming].map(row => row.class)));
  const constraints = model.records.filter(({ form }) => ['constrain', 'mlsconstrain', 'validatetrans', 'mlsvalidatetrans'].includes(form[0])
    && atoms(form[1]).some(value => touchedClasses.has(value))).map(record => ({ id: record.id, cil: print(record.form),
      runtimeIdentityAndLevelsEvaluated: false }));
  const attributes = sorted(new Set(Object.values(nodes).flatMap(node => node.attributes))).map(name => ({ name,
    members: sorted(model.expand(name)), definitions: model.records.filter(({ form }) => form[0] === 'typeattributeset' && form[1] === name)
      .map(record => ({ id: record.id, cil: print(record.form) })) }));
  const peers = new Set(Object.values(nodes).flatMap(node => [...node.outgoing, ...node.incoming].map(row => row.peer)));
  const filesystemContexts = model.records.filter(({ form }) => ['genfscon', 'fsuse', 'sidcontext'].includes(form[0])
    && atoms(form).some(value => peers.has(value))).map(record => ({ id: record.id, cil: print(record.form) }));
  const identityConstraints = model.records.filter(({ form }) => ['user', 'userrole', 'userlevel', 'userrange', 'mls', 'policycap'].includes(form[0]))
    .map(record => ({ id: record.id, cil: print(record.form) }));
  return { nodes, rules: [...relevant.values()], attributes, constraints, filesystemContexts, identityConstraints,
    preConstraintTypeEnforcementCompleteForSelectedInputs: true, kernelEffectiveAccessProven: false };
}

function edgeKeys(node, direction, rename) {
  return new Set(node[direction].flatMap(row => row.permissions.map(permission => `${rename(row.peer)}:${row.class}:${permission}`)));
}

export function compareObligations(donor, stock, subject) {
  // Explicit comparison normalization only; no CIL alias or relabel is emitted.
  const names = new Map([[subject.donor, subject.stock], [`${subject.donor}_exec`, `${subject.stock}_exec`]]);
  const rename = name => names.get(name) ?? name;
  return ['domain', 'exec', 'service'].map(facet => {
    const qName = facet === 'domain' ? subject.donor : facet === 'exec' ? `${subject.donor}_exec` : subject.serviceType;
    const rName = facet === 'domain' ? subject.stock : facet === 'exec' ? `${subject.stock}_exec` : subject.serviceType;
    const qNode = donor.nodes[qName], rNode = stock.nodes[rName];
    return { facet, donorType: qName, stockType: rName,
      directions: ['outgoing', 'incoming'].map(direction => {
        const q = edgeKeys(qNode, direction, rename), r = edgeKeys(rNode, direction, value => value);
        return { direction, donorPermissions: q.size, stockPermissions: r.size,
          donorOnly: sorted(difference(q, r)), stockOnly: sorted(difference(r, q)) };
      }), extendedDirections: ['outbound', 'inbound'].map(direction => {
        const q = extendedKeys(qNode, direction, rename), r = extendedKeys(rNode, direction, value => value);
        return { direction, baseIoctlGrantRequired: true, kernelIoctlDecisionProven: false,
          differences: sorted(new Set([...q.keys(), ...r.keys()])).flatMap(key => {
          const donorOnly = intervalDifference(q.get(key) ?? [], r.get(key) ?? []);
          const stockOnly = intervalDifference(r.get(key) ?? [], q.get(key) ?? []);
          return donorOnly.length || stockOnly.length ? [{ peerClassOperation: key, donorOnly, stockOnly }] : [];
        }) };
      }), donorAttributeMemberships: qNode.attributes, stockAttributeMemberships: rNode.attributes,
      donorExtendedPermissions: qNode.allowx, stockExtendedPermissions: rNode.allowx,
      donorTransitions: qNode.transitions, stockTransitions: rNode.transitions,
      unknownPeersAreNotRenamed: true, comparisonNormalizesOnlyTwoReviewedNames: true };
  });
}

export function verifyRunMetadata(run, pin) {
  if (String(run.id) !== pin.id || run.head_sha !== pin.commit || run.path !== pin.workflow
    || run.repository?.full_name !== PINS.repository || run.status !== 'completed' || run.conclusion !== 'success'
    || run.run_attempt !== 1) throw new Error(`Pinned run provenance differs: ${pin.id}`);
  return { id: pin.id, commit: pin.commit, workflow: pin.workflow, attempt: run.run_attempt };
}

function boundedRead(filename, max = 1024 * 1024) {
  const stat = fs.lstatSync(filename);
  if (!stat.isFile() || stat.size > max) throw new Error(`Expected bounded regular input: ${path.basename(filename)}`);
  return fs.readFileSync(filename);
}

export function verifyReports(reportFiles) {
  const reports = {};
  for (const [key, pin] of Object.entries(PINS.runs)) {
    const bytes = boundedRead(reportFiles[key]);
    if (sha256(bytes) !== pin.sha256) throw new Error(`Pinned report checksum differs: ${key}`);
    reports[key] = JSON.parse(bytes);
  }
  const { audit, platform, candidate } = reports;
  const historical = verifyHistory(platform, candidate);
  if (audit.run !== PINS.runs.audit.id || audit.mode !== 'hosted-static-rom-service-audit'
    || audit.artifactRuns.platform !== PINS.runs.platform.id || audit.artifactRuns.candidate !== PINS.runs.candidate.id
    || audit.strictControls.executed !== true || audit.strictControls.stock.compiled !== true
    || audit.strictControls.unchangedCandidate.compiled !== false || audit.policySourceChecks.length !== 9
    || audit.policySourceChecks.some(item => item.actualRomBytesMatched !== true)) throw new Error('Incomplete fixed ROM policy/service audit');
  return { ...reports, historical };
}

function policyLogical(name) {
  const [, part, ...rest] = name.split('/');
  return `/${part === 'platform' ? 'system' : part}/etc/selinux/${rest.join('/')}`;
}

function contextSourceNames(audit) {
  return ['donor', 'base'].flatMap(role => audit.policyManifest[role].filter(item => item.path.endsWith('_contexts')).map(item => {
    const match = item.path.match(/^\/(system|system_ext|product|vendor|odm)\/etc\/selinux\/([A-Za-z0-9_]+_contexts)$/);
    if (!match) throw new Error('Unmodeled context source path');
    return `${role === 'base' ? 'vayu' : 'donor'}/${match[1] === 'system' ? 'platform' : match[1]}/${match[2]}`;
  }));
}

export function loadPinnedTexts(root, reports) {
  const { platform, audit } = reports;
  const required = [...platform.selectedStockInputs, 'donor/platform/plat_sepolicy.cil', 'donor/platform/mapping/29.0.cil'];
  const optional = ['donor/vendor/plat_pub_versioned.cil', 'donor/vendor/vendor_sepolicy.cil'];
  const contexts = contextSourceNames(audit);
  const optionalContexts = contexts.filter(name => name.startsWith('donor/vendor/'));
  const texts = new Map(), checks = [];
  for (const name of [...required, ...optional, ...contexts]) {
    if (!/^(donor|vayu)\/(platform|vendor|system_ext|product|odm)\/[A-Za-z0-9_./-]+$/.test(name) || name.split('/').includes('..')) throw new Error('Unsafe pinned input path');
    const filename = path.join(root, name);
    if (!fs.existsSync(filename) && [...optional, ...optionalContexts].includes(name)) continue;
    const bytes = boundedRead(filename, 16 * 1024 * 1024);
    const role = name.startsWith('donor/') ? 'donor' : 'base';
    const expected = audit.policySourceChecks.find(item => item.path === name)?.sha256
      ?? PINS.donorAdditionalPolicy[name] ?? audit.policyManifest[role].find(item => item.path === policyLogical(name))?.sha256;
    if (!expected || sha256(bytes) !== expected) throw new Error(`Pinned ROM text differs: ${name}`);
    texts.set(name, bytes.toString('utf8')); checks.push({ path: name, bytes: bytes.length, sha256: expected });
  }
  return { texts, checks, donorMissingInputs: optional.filter(name => !texts.has(name)),
    donorMissingContextInputs: optionalContexts.filter(name => !texts.has(name)) };
}

export function serviceIdentity(audit, subject) {
  const found = role => audit.binaries.filter(binary => binary.role === role && binary.logicalPath === (role === 'donor' ? subject.donorPath : subject.stockPath));
  const compact = binary => ({ path: binary.logicalPath, bytes: binary.bytes, sha256: binary.sha256, abi: binary.abi,
    needed: binary.needed, symbolParser: binary.symbolParser, sourceInodeSha256: sha256(binary.sourceInode),
    sourceSecurity: binary.sourceSecurity, serviceNameStringObserved: binary.strings?.matches.some(item => item.text === subject.serviceName),
    readelfEvidence: binary.readelfEvidence, transitiveDependenciesValidated: binary.transitiveDependenciesValidated,
    binaryControlFlowProven: binary.binaryControlFlowProven, executed: false });
  const declarations = audit.serviceConfiguration.services.filter(service => service.name === subject.serviceName
    || service.command.some(arg => [subject.donorPath, subject.stockPath].includes(arg)));
  const donor = found('donor'), stock = found('base');
  return { donor: donor.map(compact), stock: stock.map(compact), declarations,
    missingBinaryEvidence: audit.binaryCandidatesNotInspected.filter(item => /(?:vpsservice|perfservice)$/.test(item.path)
      && item.path.endsWith(`/${subject.donor}`)),
    initSourceFiles: ['donor', 'base'].flatMap(role => audit.policyManifest[role].filter(item => declarations.some(service => service.role === role && service.filename === item.path)).map(item => ({ role, ...item }))),
    binariesByteIdentical: donor.length === 1 && stock.length === 1 && donor[0].sha256 === stock[0].sha256,
    effectiveStartupOrderProven: false, transactionCodesAndParcelSemanticsProven: false,
    reachedAddServiceCallProven: false, implementationCompatibilityProven: false };
}

function contextObligations(texts, subject, donor, stock) {
  const names = new Set([subject.donor, `${subject.donor}_exec`, subject.stock, `${subject.stock}_exec`, subject.serviceType]);
  const peers = new Set([...donor.nodes[subject.donor].outgoing, ...stock.nodes[subject.stock].outgoing].map(row => row.peer));
  const peerContextEntries = [...texts].filter(([name]) => name.endsWith('_contexts')).flatMap(([filename, text]) =>
    text.split('\n').flatMap((line, index) => {
      if (!line || line.trimStart().startsWith('#')) return [];
      const type = line.match(/u:object_r:([A-Za-z0-9_]+):/)?.[1];
      const assigned = [...line.matchAll(/(?:^|\s)(?:domain|type)=([A-Za-z0-9_]+)/g)].map(match => match[1]);
      return (type && peers.has(type)) || assigned.some(name => peers.has(name)) ? [{ filename, line: index + 1, text: line }] : [];
    }));
  return { matchingTypeDeclarations: [...texts].filter(([name]) => name.endsWith('_contexts')).flatMap(([filename, text]) =>
    text.split('\n').flatMap((line, index) => [...names].some(name => line.includes(`:${name}:`))
      ? [{ filename, line: index + 1, text: line }] : [])),
    peerContextEntries,
    obligation: 'Choose one real executable and init declaration, reconcile persisted security.selinux plus all context readers, and verify the init transition. File-context precedence needs native lookup; Q system_ext discovery remains external work.',
    contextSelectionProven: false, xattrOrStartupOverlayEmitted: false };
}

export function createInvestigation(loaded, reports) {
  const qNames = ['donor/platform/plat_sepolicy.cil', ...Object.keys(PINS.donorAdditionalPolicy)].filter(name => loaded.texts.has(name));
  const rNames = reports.platform.selectedStockInputs;
  const qModel = policyModel(new Map(qNames.map(name => [name, loaded.texts.get(name)])));
  const rModel = policyModel(new Map(rNames.map(name => [name, loaded.texts.get(name)])));
  const focus = generation => PINS.subjects.flatMap(subject => [subject[generation], `${subject[generation]}_exec`, subject.serviceType]);
  const donor = effectiveObligations(qModel, focus('donor')), stock = effectiveObligations(rModel, focus('stock'));
  const subjects = PINS.subjects.map(subject => ({ ...subject, identity: serviceIdentity(reports.audit, subject),
    comparison: compareObligations(donor, stock, subject), contexts: contextObligations(loaded.texts, subject, donor, stock),
    blockers: subject.id === 'vps' ? [
      'No regular vpsservice binary or init service declaration was identified in the fixed audit. Policy and service-name entries alone do not identify an implementation.',
      'Executable ABI, xattr, UID/groups, dependencies, registration call and client transaction protocol are unproven. A domain alias or fabricated startup file cannot fill this gap.',
    ] : [
      'Q and R perfservice are different ELF files; R adds libavservices_minijail.so. The reached registration call, transaction codes, Parcel layout, dynamic plugin loading and peer callbacks are unproven.',
      'Q startup uses /system/bin/perfservice with perfservice_exec; R uses /system_ext/bin/perfservice with vendor_perfservice_exec. No final executable placement, persisted xattr or effective Q file-context discovery/transition is validated.',
      'Complete transitive ABI bindings, seccomp/minijail behavior and all client/callback permissions require review; direct-allow equality is insufficient.',
    ], migrationCandidateEmitted: false }));
  for (const subject of subjects) {
    const grants = edgeKeys(donor.nodes[subject.donor], 'outgoing', value => value);
    if (grants.has('ashmem_device:chr_file:open')) subject.blockers.push(
      'Q attribute-derived grants include ashmem_device:chr_file open. Stock denies this for the target domain. The reviewed native preservation probe must be rejected; only a reached-code/shared-memory audit can decide whether this grant is needed. It is not deleted here.');
  }
  return { schema: 1, status: 'blocked-implementation-and-effective-obligations-review',
    mode: 'pinned-policy-text-and-static-service-evidence', run: process.env.GITHUB_RUN_ID ?? null,
    provenance: PINS.runs, historical: reports.historical, textChecks: loaded.checks,
    policyCoverage: { donorInputs: qNames, stockInputs: rNames, donorMissingInputs: loaded.donorMissingInputs,
      donorMissingContextInputs: loaded.donorMissingContextInputs, donorContextCoverageComplete: loaded.donorMissingContextInputs.length === 0,
      donorConcreteTypes: qModel.types.size, stockConcreteTypes: rModel.types.size,
      donorVendorCoverageComplete: loaded.donorMissingInputs.length === 0,
      localDonorPlatformCoverageDoesNotEqualWholeDonorPolicy: true },
    subjects, donor, stock, strictControls: { executed: false },
    limits: ['Expanded TE grants include transitive attributes, version mappings, inbound/outbound edges, self, aliases and extended ioctls for the exact selected texts.',
      'Constraints, roles and type transitions are retained; runtime levels, UID, DAC, capabilities, seccomp and binary control flow are not proven by this finite policy model.',
      'Unknown peer types are preserved as differences. Only the two subject domain/exec names are normalized for comparison; no migration or SELinux alias is generated.',
      'A stock service contract compile does not replace either executable or remove any of the original 16 failures.'], ...gates() };
}

function focusedSummary(subject) {
  return { ...subject, contexts: { ...subject.contexts, peerContextEntries: subject.contexts.peerContextEntries.slice(0, 12),
    peerContextEntryCount: subject.contexts.peerContextEntries.length, peerContextEntriesTruncated: subject.contexts.peerContextEntries.length > 12 },
    comparison: subject.comparison.map(item => ({ ...item,
    directions: item.directions.map(direction => ({ ...direction, donorOnlyCount: direction.donorOnly.length,
      stockOnlyCount: direction.stockOnly.length, stockOnly: direction.stockOnly.slice(0, 24), stockOnlyTruncated: direction.stockOnly.length > 24 })),
    donorAttributeMembershipCount: item.donorAttributeMemberships.length, stockAttributeMembershipCount: item.stockAttributeMemberships.length,
    donorAttributeMemberships: item.donorAttributeMemberships.filter(name => !/^base_typeattr_/.test(name)),
    stockAttributeMemberships: item.stockAttributeMemberships.filter(name => !/^base_typeattr_/.test(name)),
    donorExtendedPermissions: { ruleCount: item.donorExtendedPermissions.length },
    stockExtendedPermissions: { ruleCount: item.stockExtendedPermissions.length },
    extendedDirections: item.extendedDirections.map(direction => ({ ...direction,
      differences: direction.differences.slice(0, 8), differenceCount: direction.differences.length,
      differencesTruncated: direction.differences.length > 8 })),
  })) };
}

export function writeInvestigation(report, output, evidence) {
  validateReportDirectory(output);
  if (evidence) {
    requireHostedPolicyRunner();
    fs.mkdirSync(evidence, { recursive: true });
    fs.writeFileSync(path.join(evidence, 'effective-obligations.json.gz'), gzipSync(JSON.stringify(report)));
  }
  const { donor, stock, ...rest } = report;
  const compact = { ...rest, subjects: report.subjects.map(focusedSummary),
    completeObligationsEvidence: evidence ? 'vayu-a10-policy-domain-adaptation-evidence/effective-obligations.json.gz' : null,
    localFullExpansionNotPersisted: !evidence,
    semantics: { preConstraintTypeEnforcementCompleteForSelectedInputs: true, kernelEffectiveAccessProven: false,
      donorConcreteTypes: donor.nodes ? report.policyCoverage.donorConcreteTypes : null,
      donorRelevantRules: donor.rules.length, stockRelevantRules: stock.rules.length,
      donorConstraintsRetained: donor.constraints.length, stockConstraintsRetained: stock.constraints.length,
      fullAttributeDefinitionsRetainedInHostedEvidence: Boolean(evidence) } };
  const json = JSON.stringify(compact, null, 2);
  if (Buffer.byteLength(json) > 512 * 1024) throw new Error('Small domain investigation report exceeds 512 KiB');
  writeBoundedReportFile(output, 'policy-domain-adaptation.json', json);
  const summary = '# Bounded vps/perf domain migration investigation\n\n'
    + `Status: ${report.status}. Source runs: policy 47886464839, historical candidate 47925278802, service audit 48029499436.\n\n`
    + `The original 5,350 neverallows / 16 failures / eight conflicting allows are retained. Native strict controls executed: ${report.strictControls.executed}. Complete donor vendor text coverage: ${report.policyCoverage.donorVendorCoverageComplete}.\n\n`
    + (report.romSourceComparison?.fileEntryEvidence ? `Scoped file-entry probes retained for ${report.romSourceComparison.fileEntryEvidence.length} source partitions; see romSourceComparison.fileEntryEvidence and the compressed runner transcripts. These classify path entries and persisted labels, not service registration or effective startup.\n\n` : '')
    + report.subjects.map(subject => `- ${subject.id}: ${subject.blockers.join(' ')}`).join('\n')
    + '\n\nNo executable relabel, service stub, domain alias or startup/context overlay is emitted. The stock contract and Q ashmem-grant preservation counterexamples are compile controls, not a runnable migration. Strict candidate eligibility, policy load, functionality, packaging, flashing and boot gates remain false.\n';
  writeBoundedReportFile(output, 'summary.md', summary);
  return compact;
}

function unpackPinnedTexts(archive, root, platform, audit) {
  const names = [...platform.selectedStockInputs, 'donor/platform/plat_sepolicy.cil', 'donor/platform/mapping/29.0.cil',
    ...contextSourceNames(audit).filter(name => !name.startsWith('donor/vendor/'))];
  fs.mkdirSync(root, { recursive: true });
  for (const name of names) {
    if (!/^(donor|vayu)\/(platform|system_ext|vendor|product|odm)\/[A-Za-z0-9_./-]+$/.test(name) || name.split('/').includes('..')) throw new Error('Unexpected source archive path');
    const bytes = execFileSync('tar', ['-xOzf', archive, '--', name], { maxBuffer: 16 * 1024 * 1024, timeout: 60000 });
    const target = path.join(root, name);
    fs.mkdirSync(path.dirname(target), { recursive: true }); fs.writeFileSync(target, bytes);
  }
}

function debugfsRead(image, operation, member, work, attribute) {
  const output = path.join(work, 'focused-debugfs-input');
  const request = debugfsReadRequest(operation, member, { output, work, attribute });
  if (['dump', 'xattr'].includes(operation) && fs.existsSync(output)) fs.unlinkSync(output);
  const text = execFileSync('debugfs', ['-R', request, image], { encoding: 'utf8', maxBuffer: 2 * 1024 * 1024,
    timeout: 60000, stdio: ['ignore', 'pipe', 'pipe'] });
  if (['dump', 'xattr'].includes(operation)) return fs.existsSync(output) ? boundedRead(output, 16 * 1024 * 1024) : Buffer.alloc(0);
  return text;
}

export function compareNativeIdentity(expected, actual) {
  if (!expected) {
    if (actual.regular) throw new Error('Previously unidentified service is now a regular executable');
    return { matchedPriorAbsenceObservation: actual.fileEntryStatus === 'final-entry-absent' && actual.finalEntryExamined === true,
      implementationIdentified: false };
  }
  if (!actual.regular || actual.sha256 !== expected.sha256 || actual.bytes !== expected.bytes
    || actual.sourceInodeSha256 !== sha256(expected.sourceInode)) throw new Error(`Actual pinned executable identity differs: ${expected.path}`);
  const securityAttributesUnknown = [];
  for (const attribute of ['security.selinux', 'security.capability']) {
    const before = expected.sourceSecurity.attributes[attribute], current = actual.attributes[attribute];
    if (current?.observation === 'unlisted-unknown') { securityAttributesUnknown.push(attribute); continue; }
    if (!current || !before || current.hex !== before.hex || current.bytes !== before.bytes) throw new Error(`Pinned service xattr differs: ${attribute}`);
    // The pinned audit represents unobserved attributes as zero bytes. That
    // convention and an unvalidated empty buffer cannot prove metadata identity.
    if (current.observed !== true || before.observed === false) securityAttributesUnknown.push(attribute);
  }
  return { pinnedBinaryMatched: true, pinnedBinaryAndMetadataMatched: securityAttributesUnknown.length === 0,
    metadataComparisonComplete: securityAttributesUnknown.length === 0, securityAttributesUnknown,
    implementationIdentified: true, protocolCompatibilityProven: false };
}

async function inspectFixedRomSources(policyRoot, reports, work, tracker, evidence) {
  requireHostedPolicyRunner();
  const roms = JSON.parse(fs.readFileSync(path.join(project, 'roms.json')));
  const result = { policyFiles: [], executables: [], fileEntryEvidence: [], sources: [], noRomCodeExecuted: true };
  const allChecks = loadPinnedTexts(policyRoot, reports).checks;
  const key = extractorKey();
  for (const rom of roms) {
    const pin = reports.audit.source.find(item => item.rom.role === rom.role);
    if (!pin || ['device', 'android', 'version', 'md5', 'filename'].some(name => rom[name] !== pin.rom[name])) throw new Error('Fixed source ROM pair differs');
    const archive = path.join(project, '.rom-cache/roms', `${rom.md5}.zip`);
    const vendorDirectory = vendorCacheDirectory(path.join(project, '.rom-cache'), rom, key);
    tracker.register(`${rom.role}-zip`, archive, pin.checksum.sha256);
    tracker.register(`${rom.role}-vendor`, path.join(vendorDirectory, 'vendor.img'), pin.vendorSha256);
    const checksum = await checkChecksum(archive, rom.md5);
    if (checksum.sha256 !== pin.checksum.sha256) throw new Error('Pinned ROM SHA-256 differs');
    const cached = await readVendorCache(vendorDirectory, rom, key);
    if (!cached || await fileHash(cached.image) !== pin.vendorSha256) throw new Error('Pinned vendor cache differs');
    function readPartition(image, partition, physicalRoot) {
      const logicalRoot = `/${partition}`;
      // The retained directory/inode evidence gates every later executable read.
      const fileEvidence = collectServiceFileEvidence({ image, role: rom.role, partition, physicalRoot, work, evidence,
        source: { auditRun: PINS.runs.audit.id, auditReportSha256: PINS.runs.audit.sha256,
          rom: pin.rom, zipSha256: pin.checksum.sha256, vendorSha256: pin.vendorSha256 } });
      result.fileEntryEvidence.push(fileEvidence);
      const entries = allChecks.filter(check => check.path.startsWith(`${rom.role === 'donor' ? 'donor' : 'vayu'}/`)
        && policyLogical(check.path).startsWith(`${logicalRoot}/`));
      const donorVendor = [...Object.entries(PINS.donorAdditionalPolicy).filter(([name]) => name.startsWith('donor/vendor/')),
        ...contextSourceNames(reports.audit).filter(name => name.startsWith('donor/vendor/')).map(name => [name,
          reports.audit.policyManifest.donor.find(item => item.path === policyLogical(name)).sha256])];
      if (rom.role === 'donor' && partition === 'vendor') for (const [name, expected] of donorVendor) {
        const bytes = debugfsRead(image, 'dump', `/etc/selinux/${path.basename(name)}`, work);
        if (sha256(bytes) !== expected) throw new Error(`Actual donor vendor CIL differs: ${name}`);
        const target = path.join(policyRoot, name);
        fs.mkdirSync(path.dirname(target), { recursive: true }); fs.writeFileSync(target, bytes);
        result.policyFiles.push({ path: name, sha256: expected, actualRomBytesMatched: true });
      }
      if (partition === 'vendor') {
        const versionPath = '/vendor/etc/selinux/plat_sepolicy_vers.txt';
        const expected = reports.audit.policyManifest[rom.role].find(item => item.path === versionPath);
        const bytes = debugfsRead(image, 'dump', '/etc/selinux/plat_sepolicy_vers.txt', work);
        const version = rom.role === 'donor' ? '29.0' : '30.0';
        if (!expected || sha256(bytes) !== expected.sha256 || bytes.toString('utf8') !== `${version}\n`) throw new Error('Actual pinned vendor mapping version differs');
        result.policyFiles.push({ role: rom.role, path: versionPath, sha256: expected.sha256, version, actualRomBytesMatched: true });
      }
      for (const check of entries) {
        const member = `${physicalRoot}${policyLogical(check.path).slice(logicalRoot.length)}`;
        const bytes = debugfsRead(image, 'dump', member, work);
        if (bytes.length !== check.bytes || sha256(bytes) !== check.sha256) throw new Error(`Actual ROM source text differs: ${check.path}`);
        result.policyFiles.push({ ...check, actualRomBytesMatched: true });
      }
      const logicalPaths = PINS.subjects.flatMap(subject => rom.role === 'donor' ? [subject.donorPath] : subject.id === 'vps'
        ? [subject.stockPath, '/system_ext/bin/vpsservice'] : [subject.stockPath]);
      for (const logical of logicalPaths.filter(name => name.startsWith(`${logicalRoot}/`))) {
        const member = `${physicalRoot}${logical.slice(logicalRoot.length)}`;
        const observations = fileEvidence.observations.filter(item => item.logicalPath === logical);
        if (!fileEvidence.complete || observations.length !== 1 || observations[0].role !== rom.role
          || observations[0].partition !== partition || observations[0].imagePath !== member) throw new Error('Executable lacks its exact collected file evidence');
        const observation = observations[0];
        const actual = { regular: observation.status === 'regular-file', fileEntryStatus: observation.status,
          finalEntryExamined: observation.finalEntryExamined, attributes: {} };
        if (actual.regular) {
          if (!observation.finalEntryExamined || observation.inode?.type !== 'regular' || !observation.trace.length
            || observation.trace.slice(0, -1).some(step => step.entry?.type !== 0x4000)) throw new Error('Executable path lacks verified directory ancestors');
          const bytes = debugfsRead(image, 'dump', member, work);
          if (bytes.length !== observation.inode.size) throw new Error('Executable dump differs from collected inode size');
          actual.sourceInodeSha256 = observation.inode.sourceInodeSha256;
          actual.bytes = bytes.length; actual.sha256 = sha256(bytes);
          for (const attribute of ['security.selinux', 'security.capability']) {
            const value = observation.security.find(item => item.name === attribute);
            actual.attributes[attribute] = value ? { observed: true, bytes: value.bytes, hex: value.hex }
              : { observed: false, observation: 'unlisted-unknown', absenceProven: false };
          }
        }
        const expected = reports.audit.binaries.find(item => item.role === rom.role && item.logicalPath === logical);
        result.executables.push({ role: rom.role, path: logical, ...actual, ...compareNativeIdentity(expected, actual) });
      }
    }
    for (const partition of rom.role === 'donor' ? ['system'] : ['system', 'system_ext', 'product']) {
      const members = new Set(execFileSync('unzip', ['-Z1', archive], { encoding: 'utf8', maxBuffer: 2 * 1024 * 1024 }).trim().split('\n'));
      const member = [`${partition}.new.dat.br`, `${partition}.new.dat`].find(name => members.has(name));
      if (!member || !members.has(`${partition}.transfer.list`)) throw new Error('Missing fixed source partition');
      const transfer = execFileSync('unzip', ['-p', archive, `${partition}.transfer.list`], { encoding: 'utf8', maxBuffer: 16 * 1024 * 1024 });
      const image = path.join(work, 'focused-partition.img');
      await extractMember(archive, member, image, transfer);
      const physicalRoot = partition === 'system' && /Type:\s+regular\b/.test(debugfsRead(image, 'stat', '/system/build.prop', work)) ? '/system' : '';
      readPartition(image, partition, physicalRoot);
      // Check the exact init source hash and declarations without starting it.
      const initFile = reports.audit.policyManifest[rom.role].find(item => item.path === `/${partition}/etc/init/perfservice.rc`);
      if (initFile) {
        const bytes = debugfsRead(image, 'dump', `${physicalRoot}/etc/init/perfservice.rc`, work);
        if (sha256(bytes) !== initFile.sha256 || bytes.length !== initFile.bytes) throw new Error('Pinned perfservice init source differs');
        result.policyFiles.push({ role: rom.role, path: initFile.path, sha256: initFile.sha256, actualRomBytesMatched: true });
      }
      fs.unlinkSync(image);
    }
    readPartition(cached.image, 'vendor', '');
    result.sources.push({ role: rom.role, zipSha256: checksum.sha256, vendorSha256: pin.vendorSha256,
      initialPinnedChecksPassed: true, finalCacheIntegrityReportedSeparately: true });
  }
  return result;
}

export function assertStockContract(cil, obligations) {
  const forms = parseCil(cil);
  if (forms.length !== 19) throw new Error('Reviewed stock contract statement count differs');
  for (const form of forms) {
    if (form[0] !== 'allow' || !Array.isArray(form[3]) || !Array.isArray(form[3][1])) throw new Error('Stock contract may contain only reviewed concrete allows');
    const [_, source, target, [objectClass, permissions]] = form;
    const existing = obligations.nodes[source]?.outgoing.find(row => row.peer === target && row.class === objectClass)
      ?? obligations.nodes[target]?.incoming.find(row => row.peer === source && row.class === objectClass);
    if (!existing || permissions.some(permission => !existing.permissions.includes(permission))) throw new Error(`Contract would widen stock permissions: ${print(form)}`);
  }
  const transitions = PINS.subjects.map(subject => {
    const transition = obligations.nodes[subject.stock]?.transitions.find(row => row.kind === 'typetransition' && row.class === 'process'
      && row.sources.length === 1 && row.sources[0] === 'init' && row.targets.length === 1 && row.targets[0] === `${subject.stock}_exec`
      && row.result.length === 1 && row.result[0] === subject.stock && row.filename === null);
    if (!transition) throw new Error(`Existing stock init transition is missing: ${subject.stock}`);
    return { domain: subject.stock, ...transition };
  });
  return { grants: forms.length, transitions, allGrantsAlreadyInStock: true, addsTypesOrAliases: false, assignsExecutables: false };
}

export function parseStrictDiagnostics(log) {
  const conflicts = [];
  for (const block of log.split(/(?=neverallow check failed at )/).filter(block => block.startsWith('neverallow check failed at '))) {
    const neverallow = block.split('\n').find(line => /^\s*\(neverallow\s/.test(line))?.trim();
    const allow = block.split('\n').find(line => /^\s*\(allow\s/.test(line))?.trim();
    if (!neverallow || !allow) throw new Error('Unrecognized strict neverallow diagnostic');
    conflicts.push({ neverallow, allow });
  }
  return conflicts;
}

function nativeStrict(root, inputs, name, work, evidence) {
  requireHostedPolicyRunner();
  const output = path.join(work, `${name}.policy`);
  const flags = ['-m', '-M', 'true', '-G', '-c', '30'];
  const result = spawnSync('secilc', [...flags, '-o', output, '-f', '/dev/null', ...inputs.map(name => path.join(root, name))], {
    encoding: 'utf8', maxBuffer: 4 * 1024 * 1024, timeout: 120000,
  });
  if (result.error) throw result.error;
  if (result.signal || result.status === null) throw new Error('Native strict compiler did not exit normally');
  const log = `${result.stdout ?? ''}${result.stderr ?? ''}`.split(work).join('<policy-domain-work>');
  const logEvidence = `${name}-strict.txt`;
  fs.writeFileSync(path.join(evidence, logEvidence), log);
  const conflicts = parseStrictDiagnostics(log);
  const binary = result.status === 0 ? boundedRead(output, 32 * 1024 * 1024) : null;
  if (fs.existsSync(output)) fs.unlinkSync(output);
  return { name, flags, compiled: result.status === 0, exit: result.status, conflicts, logEvidence,
    policyBytes: binary?.length ?? null, policySha256: binary ? sha256(binary) : null,
    neverallowDisabled: false, devicePolicyLoaded: false };
}

export function preservationProbes(obligations) {
  return PINS.subjects.map(subject => {
    const q = edgeKeys(obligations.donor.nodes[subject.donor], 'outgoing', value => value);
    if (!q.has('ashmem_device:chr_file:open')) throw new Error('Pinned Q ashmem preservation obligation disappeared');
    const cil = fs.readFileSync(path.join(project, `compat/policy-domain-adaptation/${subject.id}-preserve-q-ashmem.cil`), 'utf8');
    const forms = parseCil(cil);
    if (forms.length !== 1 || print(forms[0]) !== `(allow ${subject.stock} ashmem_device (chr_file (open)))`) throw new Error('Reviewed Q grant preservation probe changed');
    return { id: subject.id, cil, sourcePermission: 'ashmem_device:chr_file:open',
      sourceRuleIds: obligations.donor.nodes[subject.donor].outgoing.find(row => row.peer === 'ashmem_device' && row.class === 'chr_file').rules,
      expectedStrictResult: 'neverallow-rejection', implementationUseProven: false };
  });
}

export function permissionControls() {
  return PINS.subjects.flatMap(subject => [
    { id: `${subject.id}-exec`, cil: `(neverallow init ${subject.stock}_exec (file (execute)))\n`, class: 'file', permission: 'execute' },
    { id: `${subject.id}-transition`, cil: `(neverallow init ${subject.stock} (process (transition)))\n`, class: 'process', permission: 'transition' },
    { id: `${subject.id}-entrypoint`, cil: `(neverallow ${subject.stock} ${subject.stock}_exec (file (entrypoint)))\n`, class: 'file', permission: 'entrypoint' },
    { id: `${subject.id}-registration`, cil: `(neverallow ${subject.stock} ${subject.serviceType} (service_manager (add)))\n`, class: 'service_manager', permission: 'add' },
    { id: `${subject.id}-client-call`, cil: `(neverallow system_server ${subject.stock} (binder (call)))\n`, class: 'binder', permission: 'call' },
    { id: `${subject.id}-callback-fd`, cil: `(neverallow ${subject.stock} system_server (fd (use)))\n`, class: 'fd', permission: 'use' },
  ]);
}

function runStrictControls(loaded, reports, report, root, work, evidence) {
  requireHostedPolicyRunner();
  const inputs = reports.platform.selectedStockInputs;
  const stockModel = policyModel(new Map(inputs.map(name => [name, loaded.texts.get(name)])));
  const count = stockModel.records.filter(record => record.form[0] === 'neverallow').length;
  if (count !== 5350) throw new Error('Pinned stock neverallow count differs');
  const controls = [], checkpoint = path.join(evidence, 'strict-controls.json');
  function compile(name, additions, expected, validate = () => true) {
    const generated = additions.map((cil, index) => {
      const filename = `control-${name}-${index}.cil`;
      fs.writeFileSync(path.join(root, filename), cil);
      fs.writeFileSync(path.join(evidence, filename), cil);
      return filename;
    });
    const current = nativeStrict(root, [...inputs, ...generated], name, work, evidence);
    controls.push({ ...current, expected });
    fs.writeFileSync(checkpoint, JSON.stringify({ executed: true, complete: false, controls }, null, 2));
    if (current.compiled !== (expected === 'compiled') || !validate(current)) throw new Error(`Strict control did not match reviewed result: ${name}`);
    return current;
  }
  compile('stock-positive', [], 'compiled');
  const original = donorPolicyCandidate(loaded.texts.get('donor/platform/plat_sepolicy.cil'), inputs.map(name => loaded.texts.get(name)));
  if (sha256(original.cil) !== PINS.unchangedCandidateSha256 || original.selectedForms !== 702 || original.addedTypes.length !== 76) throw new Error('Unchanged historical candidate bytes differ');
  compile('original-16-8', [original.cil], 'neverallow-rejection', current => current.conflicts.length === 16
    && new Set(current.conflicts.map(item => item.allow)).size === 8 && reports.historical.conflicts.every(item =>
      current.conflicts.some(found => found.allow === item.allow && found.neverallow === item.neverallow)));
  const contract = fs.readFileSync(path.join(project, 'compat/policy-domain-adaptation/stock-contract.cil'), 'utf8');
  const reviewedContract = assertStockContract(contract, report.stock);
  compile('reviewed-stock-contract', [contract], 'compiled');
  for (const subject of PINS.subjects) {
    const wrong = PINS.subjects.find(item => item.id !== subject.id).stock;
    const bad = `(allow ${wrong} ${subject.serviceType} (service_manager (add)))\n`;
    compile(`wrong-registration-${subject.id}`, [contract, bad], 'neverallow-rejection', current => current.conflicts.some(item =>
      item.allow === bad.trim() && item.neverallow.includes(` ${subject.serviceType} `)));
  }
  for (const control of permissionControls()) compile(`permission-${control.id}`, [contract, control.cil], 'neverallow-rejection', current =>
    current.conflicts.some(item => item.neverallow === control.cil.trim()));
  const probes = preservationProbes(report);
  for (const probe of probes) compile(`preserve-q-${probe.id}-ashmem`, [contract, probe.cil], 'neverallow-rejection', current =>
    current.conflicts.some(item => item.allow === parseCil(probe.cil).map(print)[0]));
  for (const check of loaded.checks) if (sha256(boundedRead(path.join(root, check.path), 16 * 1024 * 1024)) !== check.sha256) {
    throw new Error(`Original policy/context bytes changed during native controls: ${check.path}`);
  }
  const result = { executed: true, complete: true, neverallowStatementsInStock: count, controls,
    reviewedContract, preservationProbes: probes.map(({ cil, ...probe }) => probe),
    compiler: execFileSync('dpkg-query', ['-W', '-f=${Package} ${Version}\n', 'secilc'], { encoding: 'utf8' }).trim(),
    stockContractNativeCompiled: true, migrationCandidateNativeCompiled: false,
    strictCandidateEligibility: false, noRulesRemovedToMakeControlsPass: true, originalPolicyAndContextBytesRechecked: true,
    nativeCompilationProvesRunnableMigration: false };
  fs.writeFileSync(checkpoint, JSON.stringify(result, null, 2));
  return result;
}

async function fetchRunPins() {
  const results = await Promise.allSettled(Object.values(PINS.runs).map(async pin => {
    const response = await fetch(`https://api.github.com/repos/${PINS.repository}/actions/runs/${pin.id}`, {
      headers: { Accept: 'application/vnd.github+json', ...(process.env.GITHUB_TOKEN ? { Authorization: `Bearer ${process.env.GITHUB_TOKEN}` } : {}) },
      signal: AbortSignal.timeout(60000),
    });
    if (!response.ok) throw new Error(`Fixed run metadata HTTP ${response.status}`);
    return verifyRunMetadata(await response.json(), pin);
  }));
  for (const result of results) if (result.status === 'rejected') throw result.reason;
  return results.map(result => result.value);
}

async function main() {
  const args = process.argv.slice(2);
  const textOnly = args.includes('--text-only');
  if (!textOnly) requireHostedPolicyRunner();
  if (args.includes('--preflight-only')) {
    if (textOnly || args.length !== 1) throw new Error('Preflight accepts no input/output options');
    console.log('GitHub-hosted Linux runner accepted; no ROM inputs or output directories opened.'); return;
  }
  const option = (name, fallback) => {
    const index = args.indexOf(name);
    if (index < 0) return fallback;
    if (!args[index + 1] || args[index + 1].startsWith('--')) throw new Error(`Missing ${name} value`);
    return path.resolve(args[index + 1]);
  };
  let output;
  if (textOnly) {
    output = prepareLocalReportOutput(option('--out'));
  } else {
    if (args.includes('--out')) throw new Error('Hosted reports use the fixed project artifact directory');
    const out = path.join(project, 'policy-domain-adaptation-reports');
    fs.mkdirSync(out); output = authorizeReportDirectory(out);
  }
  cliFailureOutput = output; // Set only after host/path validation and exclusive directory creation.
  const reportFiles = { platform: option('--platform-report', path.join(project, 'policy-domain-platform-input/platform-policy.json')),
    candidate: option('--candidate-report', path.join(project, 'policy-domain-candidate-input/policy-candidate.json')),
    audit: option('--audit-report', path.join(project, 'policy-domain-audit-input/policy-service-audit.json')) };
  const reports = verifyReports(reportFiles);
  if (textOnly) {
    const root = option('--policy-root');
    if (!root) throw new Error('Local text mode requires --policy-root');
    const report = createInvestigation(loadPinnedTexts(root, reports), reports);
    writeInvestigation(report, output);
    console.log(`Bounded text investigation complete at ${output.directory}; native controls not run; ${report.policyCoverage.donorMissingInputs.length} donor vendor policy inputs missing.`);
    return;
  }
  const runMetadata = await fetchRunPins();
  const evidence = path.join(project, 'policy-domain-adaptation-evidence');
  fs.mkdirSync(evidence, { recursive: true });
  const work = fs.mkdtempSync(path.join(tmpdir(), 'vayu-policy-domain-'));
  const tracker = createCacheIntegrityTracker();
  let activeFailure;
  try {
    const completed = await withCacheIntegrity(tracker, async () => {
      const root = path.join(work, 'policy');
      unpackPinnedTexts(path.join(project, 'policy-domain-platform-input/policy-text-inputs.tar.gz'), root, reports.platform, reports.audit);
      const romSources = await inspectFixedRomSources(root, reports, work, tracker, evidence);
      const loaded = loadPinnedTexts(root, reports);
      if (loaded.donorMissingInputs.length || loaded.donorMissingContextInputs.length) throw new Error('Hosted Q policy/context coverage is incomplete');
      const report = createInvestigation(loaded, reports);
      report.runMetadata = runMetadata;
      report.romSourceComparison = romSources;
      report.currentRunCompleted = false;
      // Persist semantic evidence before any native control can fail.
      writeInvestigation(report, output, evidence);
      report.strictControls = runStrictControls(loaded, reports, report, root, work, evidence);
      return report;
    }, integrity => {
      cliCacheIntegrity = integrity;
      fs.writeFileSync(path.join(evidence, 'cache-integrity.json'), JSON.stringify(integrity, null, 2));
    });
    completed.value.cacheIntegrity = completed.integrity;
    completed.value.currentRunCompleted = true;
    writeInvestigation(completed.value, output, evidence);
    console.log('Pinned domain evidence and strict controls completed; executable migration remains blocked.');
  } catch (error) { activeFailure = error; throw error; }
  finally {
    try { fs.rmSync(work, { recursive: true, force: true }); }
    catch (error) {
      if (activeFailure) activeFailure.cleanupFailure = { code: String(error.code ?? 'CLEANUP_ERROR'), message: String(error.message).slice(0, 512) };
      else { error.cacheIntegrity = cliCacheIntegrity; throw error; }
    }
  }
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) main().catch(error => {
  // A forbidden host, invalid destination or rejected existing directory has no
  // authorized output context. In that case stderr is the sole side effect.
  if (cliFailureOutput) try {
    const textOnly = process.argv.includes('--text-only');
    writeBoundedReportFile(cliFailureOutput, 'error.json', JSON.stringify({ schema: 1, status: 'failed-incomplete-domain-investigation',
      error: { name: String(error.name).slice(0, 80), code: String(error.code ?? 'DOMAIN_INVESTIGATION_ERROR').slice(0, 80),
        message: String(error.message).slice(0, 4096) }, provenance: PINS.runs, currentRunCompleted: false,
      historical: { neverallowStatementsInStock: 5350, neverallowConflictChecks: 16, conflictingCandidateAllows: 8, currentRunCompleted: false },
      cacheIntegrity: error.cacheIntegrity ?? cliCacheIntegrity ?? { registeredInputs: 0, allRegisteredInputsRechecked: false, originalCachesUnchanged: false, reason: 'Source inspection not reached' },
      ...(error.cleanupFailure && { cleanupFailure: error.cleanupFailure }),
      retainedHostedEvidence: textOnly ? null : 'vayu-a10-policy-domain-adaptation-evidence/', ...gates() }, null, 2));
    writeBoundedReportFile(cliFailureOutput, 'summary.md', '# Domain investigation incomplete\n\n'
      + `${JSON.stringify(String(error.message).slice(0, 4096))}\n\n`
      + 'Historical 5,350 neverallows / 16 failures / eight allows remain. Read error.json for the incomplete current result and explicit cache recheck coverage. All ROM and strict migration eligibility gates remain false.\n');
  } catch (writeError) { console.error(`Bounded failure report unavailable: ${String(writeError.message).slice(0, 512)}`); }
  console.error(`${String(error.name).slice(0, 80)}: ${String(error.message).slice(0, 4096)}`); process.exitCode = 1;
});
