import { createHash } from 'node:crypto';

export const digest = bytes => createHash('sha256').update(bytes).digest('hex');
export const blobId = bytes => createHash('sha1').update(`blob ${bytes.length}\0`).update(bytes).digest('hex');
export const CLOSED_GATES = Object.freeze(Object.fromEntries([
  'actualKernelMountBehaviorObserved', 'independentApexMountEstablished', 'xiaomiBinaryEquivalenceProven',
  'donorBinaryEquivalenceProven', 'actualDtSelectionKnown', 'firstStageHandoffProven',
  'candidateReadyForHandoff', 'permissiveBootValidated', 'unencryptedDataBootValidated',
  'selinuxValidated', 'binderValidated', 'vintfValidated', 'romInitExecuted', 'policyWritten',
  'phonePartitionsRead', 'phonePartitionsWritten', 'currentPhoneSelinuxChanged', 'currentDataDecrypted',
  'deviceBootTested', 'readyToPackage', 'readyToFlash',
].map(key => [key, false])));
export const ADAPTER_CONTRACT = Object.freeze({
  bodyEdits: [],
  sourceIncludes: 'Original include directives excluded; only pinned function/global ranges are projected after full-file authentication.',
  lexicalBindings: ['mount -> apex_probe::mount', 'open -> apex_probe::open',
    'unshare -> apex_probe::unshare', 'setns -> apex_probe::setns'],
  substitutedProviders: ['android::base::Readlink', 'android::base::unique_fd',
    'android::sysprop::ApexProperties::updatable', 'android::init::IsRecoveryMode',
    'PLOG/LOG', 'InitializeSubcontexts', 'ActionManager::GetInstance', 'ServiceList::GetInstance', 'LoadBootScripts'],
  orderingWrapper: 'Exact init.cpp range 697-706 inside ProbeSecondStageOrdering; FATAL logs then throws a private marker before later RC calls.',
  inodeInterface: 'Only namespace ID strings returned by mock Readlink; pinned helpers make no stat/fstat call.',
  uniqueFdLifetime: 'In-memory integers only; no host close/open/dup/destructor operation.',
  propertyLifetime: 'Fresh process per fixture preserves unchanged function-local static cache.',
});

export function authenticate(bytes, pin) {
  if (!Buffer.isBuffer(bytes) || bytes.length !== pin.bytes || digest(bytes) !== pin.sha256
    || (pin.gitBlob !== undefined && blobId(bytes) !== pin.gitBlob)) throw new Error('Exact source bytes/hash/blob differ');
  return bytes;
}

export function projectRange(bytes, range) {
  // Complete, inclusive lines; preserve bytes, whitespace, comments and newlines.
  const lines = bytes.toString('utf8').match(/[^\n]*\n|[^\n]+$/g) ?? [];
  if (!Buffer.from(bytes.toString('utf8')).equals(bytes) || !Number.isInteger(range.firstLine)
    || !Number.isInteger(range.lastLine) || range.firstLine < 1 || range.lastLine < range.firstLine
    || range.lastLine > lines.length) throw new Error('Invalid exact source range');
  return authenticate(Buffer.from(lines.slice(range.firstLine - 1, range.lastLine).join('')), range);
}

export function makeProjection(sources, pins) {
  const parts = new Map(), observations = [];
  for (const file of pins.files) {
    const raw = authenticate(sources[file.id], file); // Full raw pin must pass before any range extraction.
    for (const range of file.ranges) {
      if (parts.has(range.id)) throw new Error('Duplicate projection range');
      parts.set(range.id, projectRange(raw, range));
      observations.push({ source: file.id, fullSourceSha256: file.sha256, ...range, bytesUnchanged: true });
    }
  }
  const get = id => {
    if (!parts.has(id)) throw new Error(`Missing projection: ${id}`);
    return parts.get(id).toString('utf8');
  };
  const namespace = ['MakeShared', 'MakePrivate', 'OpenMountNamespace', 'GetMountNamespaceId',
    'IsApexUpdatable', 'namespace-state'].map(get).join('\n');
  const text = '// AOSP 2019, Apache-2.0; original files retained alongside this projection.\n'
    + 'namespace android { namespace init { namespace {\n'
    + 'using apex_probe::mount; using apex_probe::open; using apex_probe::unshare; using apex_probe::setns;\n'
    + namespace + '}\n' + get('SetupMountNamespaces')
    + 'void ProbeSecondStageOrdering() {\n' + get('fatal-before-rc') + '}\n} }\n';
  return { text, sha256: digest(text), observations };
}

export async function fetchPinnedSource(pin, pins, fetchImpl = fetch) {
  const url = `${pins.repository}/+/${pins.revision}/${pin.member}?format=TEXT`;
  if (pins.repository !== 'https://android.googlesource.com/platform/system/core'
    || pins.revision !== '5aa0e4241029c80617a8e98b07f7f48ab6b3a3d7'
    || !['init/mount_namespace.cpp', 'init/init.cpp'].includes(pin.member)
    || !Number.isSafeInteger(pin.bytes) || pin.bytes < 1 || pin.bytes > 64 * 1024) throw new Error('Fixed source endpoint/budget required');
  const response = await fetchImpl(url, { redirect: 'error', signal: AbortSignal.timeout(20000) });
  if (response.status !== 200 || !response.body) throw new Error(`Source HTTP failure: ${response.status}`);
  const chunks = []; let size = 0;
  const maximum = 4 * Math.ceil(pin.bytes / 3);
  try {
    for await (const chunk of response.body.values({ preventCancel: true })) {
      size += chunk.length;
      if (size > maximum) throw new Error('Source response budget exhausted');
      chunks.push(Buffer.from(chunk));
    }
  } catch (error) { void response.body.cancel().catch(() => {}); throw error; }
  const encoded = Buffer.concat(chunks).toString('utf8');
  if (encoded.length !== maximum || !/^[A-Za-z0-9+/]+={0,2}$/.test(encoded)) throw new Error('Canonical base64 source required');
  const raw = Buffer.from(encoded, 'base64');
  if (raw.toString('base64') !== encoded) throw new Error('Noncanonical source encoding');
  return authenticate(raw, pin);
}
