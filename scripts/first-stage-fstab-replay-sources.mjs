import { createHash } from 'node:crypto';

export const digest = bytes => createHash('sha256').update(bytes).digest('hex');
export const blobId = bytes => createHash('sha1').update(`blob ${bytes.length}\0`).update(bytes).digest('hex');

export function gitTreeId(entries) {
  if (!Array.isArray(entries) || entries.length > 4096) throw new Error('Bounded Git tree entries required');
  const sorted = entries.map(e => {
    if (typeof e.name !== 'string' || !e.name || e.name === '.' || e.name === '..' || /[\0/]/.test(e.name)
      || !/^[a-f0-9]{40}$/.test(e.id) || ![16384, 33188, 33261, 40960, 57344].includes(e.mode)
      || (e.mode === 16384 ? e.type !== 'tree' : e.mode === 57344 ? e.type !== 'commit' : e.type !== 'blob')) {
      throw new Error('Invalid Git tree row');
    }
    return { ...e, order: Buffer.from(e.name + (e.type === 'tree' ? '/' : '')) };
  }).sort((a, b) => Buffer.compare(a.order, b.order));
  const bytes = Buffer.concat(sorted.flatMap(e => [Buffer.from(`${e.mode.toString(8)} ${e.name}\0`), Buffer.from(e.id, 'hex')]));
  return createHash('sha1').update(`tree ${bytes.length}\0`).update(bytes).digest('hex');
}

export function authenticateBytes(bytes, pin, label = 'input') {
  if (!Buffer.isBuffer(bytes) || bytes.length !== pin.bytes || digest(bytes) !== pin.sha256) {
    throw new Error(`${label}: exact byte length/SHA-256 mismatch`);
  }
  return bytes;
}

// Inclusive, 1-based complete source lines; no rewriting, token substitution or body edits.
export function projectRange(bytes, range) {
  const lines = bytes.toString('utf8').match(/[^\n]*\n|[^\n]+$/g) ?? [];
  if (!Number.isInteger(range.first) || !Number.isInteger(range.last)
    || range.first < 1 || range.last < range.first || range.last > lines.length) {
    throw new Error('Invalid source projection range');
  }
  const part = Buffer.from(lines.slice(range.first - 1, range.last).join(''));
  authenticateBytes(part, range, 'source projection');
  return part.toString('utf8');
}

export function makeProjection(sources, pins) {
  const parts = new Map();
  const observations = [];
  for (const pin of pins.sources) {
    const bytes = authenticateBytes(sources[pin.id], pin, pin.id);
    if (blobId(bytes) !== pin.blob) throw new Error(`${pin.id}: Git blob differs`);
    for (const range of pin.projections ?? []) {
      if (parts.has(range.id)) throw new Error('Duplicate source projection');
      parts.set(range.id, projectRange(bytes, range));
      observations.push({ source: pin.id, ...range, fullSourceSha256: pin.sha256,
        semanticBodyBytesPreserved: true });
    }
  }
  const get = id => {
    if (!parts.has(id)) throw new Error(`Missing projection ${id}`);
    return parts.get(id);
  };
  const text = '#include "backend.h"\n'
    + 'namespace android { namespace base {\n' + get('int-property') + '} }\n'
    + '#define access replay_access\n#define fopen replay_fopen\n#define opendir replay_opendir\n'
    + '#define readdir replay_readdir\n#define closedir replay_closedir\n'
    + '#define sysconf replay_sysconf\n#define fmemopen replay_fmemopen\n'
    + get('boot-config')
    + get('slot-select')
    + 'namespace android { namespace fs_mgr { namespace {\n'
    + get('fstab-private') + '}\n' + get('fstab-public') + '} }\n'
    + get('dt-globals')
    + 'namespace android { namespace init {\nusing namespace android::fs_mgr;\n'
    + get('first-stage-selection') + '} }\n'
    + '#undef access\n#undef fopen\n#undef opendir\n#undef readdir\n#undef closedir\n'
    + '#undef sysconf\n#undef fmemopen\n';
  return { text, observations, sha256: digest(text) };
}

export function parseGitiles(bytes) {
  if (bytes.length > 1024 * 1024 || !bytes.toString('utf8').startsWith(")]}'\n")) {
    throw new Error('Bounded Gitiles JSON required');
  }
  return JSON.parse(bytes.toString('utf8').slice(5));
}

export function verifySourceTree(repository, commit, trees, sources) {
  if (commit.commit !== repository.commit || commit.tree !== repository.tree) {
    throw new Error('Pinned source commit/root tree differs');
  }
  for (const pin of repository.trees) {
    const tree = trees[pin.path];
    if (tree?.id !== pin.id || !Array.isArray(tree.entries) || tree.entries.length > 4096 || gitTreeId(tree.entries) !== pin.id) {
      throw new Error('Pinned source directory tree differs');
    }
    const names = new Set();
    for (const entry of tree.entries) {
      if (names.has(entry.name)) throw new Error('Ambiguous Git tree entry');
      names.add(entry.name);
    }
    if (pin.path) {
      const slash = pin.path.lastIndexOf('/');
      const parent = trees[slash === -1 ? '' : pin.path.slice(0, slash)];
      const row = parent?.entries.find(e => e.name === pin.path.slice(slash + 1));
      if (row?.type !== 'tree' || row.id !== pin.id) throw new Error('Broken source tree ancestry');
    }
  }
  for (const pin of sources) {
    const slash = pin.member.lastIndexOf('/');
    const row = trees[pin.member.slice(0, slash)]?.entries.find(e => e.name === pin.member.slice(slash + 1));
    if (row?.type !== 'blob' || row.mode !== 33188 || row.id !== pin.blob) {
      throw new Error('Source not bound to pinned ordinary Git blob/tree');
    }
  }
}
