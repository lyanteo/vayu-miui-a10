import { authenticateBytes, digest } from './first-stage-fstab-replay-sources.mjs';

export const DT_DIRECTORY = '/proc/device-tree/firmware/android';
export const SKIP_PATH = '/system/system_ext/etc/init/config/skip_mount.cfg';
const own = (o, k) => Object.hasOwn(o, k);
const bounded = (n, max) => Number.isSafeInteger(n) && n >= 0 && n <= max;
const pathOK = s => typeof s === 'string' && s.length < 512 && /^\/(?:[A-Za-z0-9_@#,+.:-]+\/)*[A-Za-z0-9_@#,+.:-]+$/.test(s)
  && !s.split('/').some(p => p === '.' || p === '..');
const text = b => Buffer.from(b, 'hex').toString('latin1');
const copy = x => structuredClone(x);
const freeze = x => {
  for (const value of Object.values(x)) if (value && typeof value === 'object') freeze(value);
  return Object.freeze(x);
};

export function authenticateDtReport(bytes, pin) {
  authenticateBytes(bytes, pin, 'completed DT report');
  const report = JSON.parse(bytes);
  if (report.run !== pin.run || report.commit !== pin.commit || report.auditCompleted !== true
    || report.dtInventoryCompleted !== true || report.allInputsUnchanged !== true
    || report.temporaryCleanupPassed !== true || report.treeCount !== 25
    || report.actualDtSelectionKnown !== false || report.actualFstabSelectionKnown !== false
    || report.overlaysApplied !== false || report.sourceFunctionsExecuted !== false
    || report.xiaomiBinaryEquivalenceProven !== false || report.readyToPackage !== false
    || report.readyToFlash !== false || report.deviceBootTested !== false
    || report.ramdisk?.views?.symlinks?.length !== 0 || report.ramdisk.views.forceNormalBoot.length !== 0
    || report.ramdisk.fullBootloaderCmdlineKnown !== false || !Array.isArray(report.trees)
    || report.trees.length !== 25 || new Set(report.trees.map(t => t.id)).size !== 25) {
    throw new Error('Completed immutable DT inventory contract differs');
  }
  const boot = report.trees.filter(t => /^boot-dtb-[0-4]$/.test(t.id));
  if (boot.length !== 5 || report.ramdisk.fallbackInitial.conditionalFileFirstStageEntries.length !== 6) {
    throw new Error('Five boot-tree identities and six conditional file rows required');
  }
  return report;
}

export function authenticateCandidateFstab(bytes, pin) {
  authenticateBytes(bytes, pin, 'complete candidate fstab');
  const o = pin.origin;
  if (pin.file !== 'candidate-fstab.qcom' || !bounded(pin.bytes, 65536) || !pin.bytes
    || o?.repository !== 'lyanteo/vayu-miui-a10' || !/^[1-9][0-9]*$/.test(o?.run ?? '')
    || !/^[a-f0-9]{40}$/.test(o?.commit ?? '') || !/^[1-9][0-9]*$/.test(o?.artifactId ?? '')
    || o?.artifact !== 'vayu-a10-experimental-profile' || !bounded(o?.artifactBytes, 1024 * 1024) || !o.artifactBytes
    || !/^[a-f0-9]{64}$/.test(o?.artifactSha256 ?? '') || o?.member !== 'candidate/vendor/etc/fstab.qcom'
    || o?.equalRamdiskMember !== 'ramdisk-fstab.qcom.txt' || o?.profile?.member !== 'experimental-profile.json'
    || !bounded(o?.profile?.bytes, 1024 * 1024) || !o.profile.bytes
    || !/^[a-f0-9]{64}$/.test(o?.profile?.sha256 ?? '')) throw new Error('Complete candidate provenance required');
  return freeze({ text: bytes.toString('latin1'), binding: copy(pin) });
}

// This validates authenticated inventory rows; it does not parse FDT or decide bootloader selection.
export function inventoryFixture(bytes, tree, container) {
  authenticateBytes(bytes, tree.inventory, `${tree.id} full inventory`);
  const inv = JSON.parse(bytes);
  if (inv.schema !== 1 || inv.validator !== 'libfdt:fdt_check_full' || inv.valid !== true
    || inv.totalsize !== container.size || container.sha256 !== tree.sha256
    || !Array.isArray(inv.nodes) || inv.nodes.length !== tree.nodeCount || inv.nodeCount !== tree.nodeCount
    || inv.propertyCount !== tree.propertyCount || !bounded(inv.nodes.length, 8192)
    || !bounded(inv.propertyCount, 65536)) throw new Error('Inventory/tree identity or bounds differ');
  const seen = new Set(), nodes = [];
  let count = 0, selectedBytes = 0, selectedProperties = 0;
  for (const node of inv.nodes) {
    if ((node.path !== '/' && !pathOK(node.path)) || seen.has(node.path)
      || !bounded(node.offset, inv.totalsize) || !Array.isArray(node.properties)
      || node.properties.length > 4096) throw new Error('Malformed/ambiguous inventory node');
    seen.add(node.path);
    const names = new Set();
    for (const p of node.properties) {
      if (typeof p.name !== 'string' || !/^[A-Za-z0-9_@#,+.:-]+$/.test(p.name)
        || p.name === '.' || p.name === '..' || names.has(p.name) || !bounded(p.offset, inv.totalsize)
        || !bounded(p.bytes, 65536) || typeof p.hex !== 'string' || !/^(?:[0-9a-f]{2})*$/.test(p.hex)
        || p.hex.length !== p.bytes * 2) throw new Error('Malformed/ambiguous inventory property');
      names.add(p.name); count++;
    }
    if (node.path === '/firmware/android' || node.path.startsWith('/firmware/android/')) {
      selectedBytes += node.properties.reduce((n, p) => n + p.bytes, 0);
      selectedProperties += node.properties.length;
      nodes.push(node);
    }
  }
  if (!seen.has('/') || count !== inv.propertyCount || nodes.length > 64
    || selectedProperties > 256 || selectedBytes > 65536) throw new Error('Inventory completeness/fixture budget');
  for (const node of inv.nodes) if (node.path !== '/') {
    const slash = node.path.lastIndexOf('/');
    if (!seen.has(slash === 0 ? '/' : node.path.slice(0, slash))) throw new Error('Inventory parent missing');
  }
  const fixture = emptyFixture();
  for (const node of nodes) {
    const dir = '/proc/device-tree' + node.path;
    fixture.dirs[dir] = nodes.filter(n => n.path.startsWith(node.path + '/')
      && !n.path.slice(node.path.length + 1).includes('/')).map(n => n.path.slice(node.path.length + 1));
    for (const p of node.properties) fixture.files[`${dir}/${p.name}`] = text(p.hex);
  }
  return { fixture, binding: { tree: tree.id, treeSha256: tree.sha256, inventory: tree.inventory,
    selectedNodes: nodes.length, selectedProperties, selectedBytes,
    exposure: 'hypothetical-unmodified-default-directory', overlaysApplied: false } };
}

export function emptyFixture() {
  return { entry: 'first', files: { '/proc/cmdline': 'androidboot.hardware=qcom' },
    dirs: {}, properties: {}, postFiles: {}, post: false };
}
export function syntheticDt() {
  const f = emptyFixture();
  f.dirs[DT_DIRECTORY] = ['fstab'];
  f.dirs[`${DT_DIRECTORY}/fstab`] = ['vendor'];
  f.dirs[`${DT_DIRECTORY}/fstab/vendor`] = [];
  for (const [name, value] of Object.entries({ compatible: 'android,firmware',
    'fstab/compatible': 'android,fstab', 'fstab/vendor/dev': '/dev/mock/vendor',
    'fstab/vendor/type': 'ext4', 'fstab/vendor/mnt_flags': 'ro,barrier=1,discard',
    'fstab/vendor/fsmgr_flags': 'wait,avb' })) f.files[`${DT_DIRECTORY}/${name}`] = value + '\0';
  return f;
}

export function encodeFixture(f) {
  if (!f || Object.keys(f).sort().join(',') !== 'dirs,entry,files,post,postFiles,properties'
    || !['first', 'default'].includes(f.entry) || typeof f.post !== 'boolean') throw new Error('Closed fixture schema required');
  const rows = [['M', 'entry', f.entry]];
  const views = [['F', f.files], ['D', f.dirs], ['P', f.properties], ['V', f.postFiles]];
  for (const [kind, view] of views) {
    if (!view || typeof view !== 'object' || Array.isArray(view)) throw new Error('Explicit fixture maps required');
    for (const [key, raw] of Object.entries(view)) {
      if (kind === 'P' ? !/^ro\.[a-zA-Z0-9_.-]+$/.test(key) : !pathOK(key)) throw new Error('Unsafe fixture key');
      if (kind === 'D' && (!Array.isArray(raw) || new Set(raw).size !== raw.length
        || raw.some(n => !/^[A-Za-z0-9_@#+:-][A-Za-z0-9_@#+.:-]{0,199}$/.test(n)))) throw new Error('Ambiguous fixture directory');
      const value = kind === 'D' ? raw.join(',') : raw;
      if (typeof value !== 'string' || value.length > 65536 || /[^\u0000-\u00ff]/.test(value)
        || (kind === 'P' && value.includes('\0'))) throw new Error('Bounded byte fixture values required');
      if (kind === 'D' && own(f.files, key) || kind === 'F' && own(f.dirs, key)) throw new Error('File/directory collision');
      if (key === '/metadata/gsi/dsu/booted') throw new Error('DSU outside bounded replay');
      rows.push([kind, key, value]);
    }
  }
  if (!own(f.files, '/proc/cmdline')) throw new Error('Explicit mocked cmdline required');
  if (f.post) rows.push(['S', 'post', '1']);
  const encoded = rows.map(([kind, key, value]) => `${kind}\t${Buffer.from(key).toString('hex')}\t${Buffer.from(value, 'latin1').toString('hex')}\n`).join('');
  if (rows.length > 1024 || Buffer.byteLength(encoded) > 262144) throw new Error('Fixture exhaustion');
  return encoded;
}

export function reconstructRows(rows) {
  if (!Array.isArray(rows) || rows.length !== 6) throw new Error('Exactly six report-derived rows required');
  return rows.map(r => {
    const cells = [r.source, r.mountPoint, r.fsType, r.mountFlags?.join(','), r.managerFlags?.join(',')];
    if (cells.some(c => typeof c !== 'string' || !c || /[\s\0]/.test(c))) throw new Error('Malformed report-derived fstab row');
    return cells.join(' ') + '\n';
  }).join('');
}

// The recorded hash binds the registration snapshot and the exact persisted stdin bytes.
export function verifyScenarioInput(scenario, persisted) {
  const encoded = Buffer.from(encodeFixture(scenario.fixture));
  if (scenario.binding?.candidate) {
    const file = scenario.binding.candidateFile;
    if (file === null) {
      if (own(scenario.fixture.files, '/fstab.qcom')) throw new Error('Candidate visible in measured empty fixture view');
    } else {
      if (file !== '/fstab.qcom') throw new Error('Unreviewed candidate fixture path');
      authenticateCandidateFstab(Buffer.from(scenario.fixture.files[file] ?? '', 'latin1'), scenario.binding.candidate);
    }
  }
  const expected = { bytes: scenario.fixtureBytes, sha256: scenario.fixtureSha256 };
  authenticateBytes(encoded, expected, `${scenario.id} registered fixture`);
  const bytes = persisted ?? encoded;
  authenticateBytes(bytes, expected, `${scenario.id} persisted fixture`);
  if (!bytes.equals(encoded)) throw new Error('Persisted fixture differs from registered snapshot');
  return bytes;
}

export function makeCases(report, bound, candidate) {
  const cases = [];
  const add = (id, fixture, expected, binding = { kind: 'synthetic-source-control' }) => {
    const encoded = encodeFixture(fixture);
    const fileParsers = expected.file && own(fixture.files, expected.file) ? 1 : 0;
    const dtParsers = expected.parserCount - fileParsers;
    // These are explicit source-control obligations, not a JS fstab/parser implementation.
    const dtOutcomes = expected.branch === 'dt-first' ? ['parsed']
      : expected.branch === 'default' ? [dtParsers === 1 ? 'parsed' : 'generation-failed']
        : dtParsers === 2 ? ['parser-rejected', 'parser-rejected'] : ['generation-failed', 'generation-failed'];
    if (dtOutcomes.filter(x => x !== 'generation-failed').length !== dtParsers) throw new Error('Unspecified per-attempt parser obligation');
    cases.push(freeze(copy({ id, fixture, expected: { ...expected, dtOutcomes }, binding,
      fixtureBytes: Buffer.byteLength(encoded), fixtureSha256: digest(encoded) })));
  };
  const rows = report.ramdisk.fallbackInitial.conditionalFileFirstStageEntries;
  const reconstructed = reconstructRows(rows), rowMounts = rows.map(r => r.mountPoint);
  for (const { fixture: initial, binding } of bound) {
    const f = copy(initial);
    f.files['/proc/cmdline'] = report.ramdisk.headerCmdline;
    f.files['/fstab.qcom'] = reconstructed;
    const hasDt = binding.tree !== 'boot-dtb-4';
    add(`${binding.tree}-initial-first`, f, { mounts: hasDt ? ['/vendor'] : rowMounts,
      firstStage: hasDt ? [0] : rowMounts.map(() => 1), branch: hasDt ? 'dt-first' : 'fallback-first',
      parserCount: 1, file: hasDt ? null : '/fstab.qcom' }, { ...binding,
      fstab: 'six report-derived rows reconstructed; not original full ramdisk fstab bytes',
      assumptions: ['No bootloader mutation/overlay or android_dt_dir override', 'Header-only cmdline; no existing boot properties',
        'Initial ramdisk view, no recovery, no DSU, no early skip config'] });
    f.entry = 'default';
    add(`${binding.tree}-initial-default`, f, { mounts: hasDt ? ['/vendor', ...rowMounts] : rowMounts,
      branch: 'default', parserCount: hasDt ? 2 : 1, file: '/fstab.qcom' }, binding);
    if (!hasDt) {
      f.entry = 'first'; delete f.files['/fstab.qcom'];
      f.files['/proc/cmdline'] += ' androidboot.force_normal_boot=1';
      add('boot-dtb-4-hypothetical-force-normal-view', f, { mounts: [], branch: 'fallback-first', parserCount: 0, file: null },
        { ...binding, view: 'measured empty force-normal-boot ramdisk view; root switch not executed' });
    }
  }
  if (candidate) {
    const authenticated = authenticateCandidateFstab(Buffer.from(candidate.text, 'latin1'), candidate.binding);
    // Explicit obligations for the full authenticated file, not a JavaScript fstab parser.
    const firstMounts = ['/system', '/system_ext', '/product', '/vendor', '/odm', '/metadata'];
    const fileMounts = [...firstMounts, '/data', '/storage/sdcard1', '/storage/sdcard1', '/vendor/firmware_mnt',
      '/vendor/dsp', '/mnt/vendor/persist', '/vendor/bt_firmware', '/misc', '/storage/usbotg', '/cache'];
    for (const { fixture: initial, binding } of bound) {
      const f = copy(initial), hasDt = binding.tree !== 'boot-dtb-4';
      f.files['/proc/cmdline'] = report.ramdisk.headerCmdline;
      f.files['/fstab.qcom'] = authenticated.text;
      const candidateBinding = { ...binding, candidate: authenticated.binding, candidateFile: '/fstab.qcom',
        view: 'initial ramdisk; no root switch executed',
        assumptions: ['Unmodified default-directory DT, no overlays, header-only cmdline, no preexisting properties',
          'No recovery, no DSU or early skip file; actual Xiaomi selection/branch remains unknown'] };
      const first = { mounts: firstMounts, firstStage: firstMounts.map(() => 1), branch: 'fallback-first',
        parserCount: 1, file: '/fstab.qcom' };
      add(`candidate-${binding.tree}-initial-first`, f, hasDt
        ? { mounts: ['/vendor'], firstStage: [0], branch: 'dt-first', parserCount: 1, file: null } : first, candidateBinding);
      f.entry = 'default';
      add(`candidate-${binding.tree}-initial-default`, f, { mounts: [...(hasDt ? ['/vendor'] : []), ...fileMounts],
        firstStage: [...(hasDt ? [0] : []), ...fileMounts.map((_, i) => Number(i < firstMounts.length))],
        branch: 'default', parserCount: hasDt ? 2 : 1, file: '/fstab.qcom' }, candidateBinding);
      if (!hasDt) {
        const force = copy(f); force.entry = 'first'; delete force.files['/fstab.qcom'];
        force.files['/proc/cmdline'] += ' androidboot.force_normal_boot=1';
        add('candidate-boot-dtb-4-hypothetical-force-normal-view', force,
          { mounts: [], branch: 'fallback-first', parserCount: 0, file: null },
          { ...candidateBinding, candidateFile: null, view: 'measured empty force-normal-boot view; no root switch executed' });
        for (const visible of [false, true]) {
          const post = copy(f); post.entry = 'first'; post.post = true;
          if (visible) post.postFiles[SKIP_PATH] = '/system\n';
          add(`candidate-boot-dtb-4-hypothetical-post-skip-${visible ? 'visible' : 'absent'}`, post,
            { ...first, beforePostEnabled: firstMounts, skipEnabledMounts: visible ? firstMounts.slice(1) : firstMounts },
            { ...candidateBinding, view: 'hypothetical post-switch skip-only view; no root switch executed',
              skipText: 'synthetic /system line if visible; not recovered Xiaomi skip configuration' });
        }
      }
    }
  }
  const fallbackText = 'system /system ext4 ro wait,logical,first_stage_mount\nother /late ext4 ro wait\n';
  const base = () => { const f = syntheticDt(); f.files['/fstab.qcom'] = fallbackText; return f; };
  const dtExpected = { mounts: ['/vendor'], firstStage: [0], branch: 'dt-first', parserCount: 1, file: null };
  const fallbackExpected = { mounts: ['/system'], firstStage: [1], branch: 'fallback-first', parserCount: 1, file: '/fstab.qcom' };
  for (const status of [null, 'ok', 'okay', 'disabled']) {
    const f = base(); if (status !== null) f.files[`${DT_DIRECTORY}/fstab/status`] = status + '\0';
    add(`fstab-status-${status ?? 'absent'}`, f, status === 'disabled' ? fallbackExpected : dtExpected);
  }
  for (const status of ['ok', 'okay', 'disabled']) {
    const f = base(); f.files[`${DT_DIRECTORY}/fstab/vendor/status`] = status + '\0';
    add(`child-status-${status}`, f, status === 'disabled' ? fallbackExpected : dtExpected);
  }
  for (const property of ['dev', 'type', 'mnt_flags', 'fsmgr_flags']) {
    const f = base(); delete f.files[`${DT_DIRECTORY}/fstab/vendor/${property}`];
    add(`required-${property}-absent`, f, fallbackExpected);
  }
  for (const property of ['compatible', 'fstab/compatible']) {
    for (const value of [null, 'wrong']) {
      const f = base(); if (value === null) delete f.files[`${DT_DIRECTORY}/${property}`];
      else f.files[`${DT_DIRECTORY}/${property}`] = value + '\0';
      add(`${property.replaceAll('/', '-')}-${value ?? 'absent'}`, f, fallbackExpected);
    }
  }
  {
    const f = base(); f.files[`${DT_DIRECTORY}/fstab/vendor/fsmgr_flags`] = '\0';
    add('generated-dt-real-parser-rejects-empty-fifth-field', f, { ...fallbackExpected, parserCount: 3 });
  }
  {
    const f = base(); f.dirs[`${DT_DIRECTORY}/fstab`] = ['vendor', 'extra', 'disabled'];
    f.dirs[`${DT_DIRECTORY}/fstab/extra`] = [];
    f.dirs[`${DT_DIRECTORY}/fstab/disabled`] = [];
    for (const [k, v] of Object.entries({ dev: '/dev/mock/extra', type: 'ext4', mnt_flags: 'ro', fsmgr_flags: 'wait', mnt_point: '/alpha' })) {
      f.files[`${DT_DIRECTORY}/fstab/extra/${k}`] = v + '\0';
    }
    f.files[`${DT_DIRECTORY}/fstab/disabled/status`] = 'disabled\0';
    add('optional-mountpoint-lexical-sort-disabled-incomplete-child', f, { ...dtExpected, mounts: ['/alpha', '/vendor'], firstStage: [0, 0] });
  }
  {
    const f = base(); f.entry = 'default';
    add('default-appends-file-without-first-stage-filter', f, { mounts: ['/vendor', '/system', '/late'], firstStage: [0, 1, 0], branch: 'default', parserCount: 2, file: '/fstab.qcom' });
  }
  {
    const f = base(); f.files[SKIP_PATH] = '/vendor\n';
    add('dt-success-skip-to-empty-still-does-not-fallback', f, { ...dtExpected, skipEnabledMounts: [] });
  }
  {
    const f = base(); f.entry = 'default'; f.files['/fstab.qcom'] = 'malformed /system ext4 ro\n';
    add('default-keeps-dt-when-selected-file-parser-fails', f, { mounts: ['/vendor'], firstStage: [0], branch: 'default', parserCount: 2, file: '/fstab.qcom' });
  }
  const fallback = () => { const f = base(); delete f.files[`${DT_DIRECTORY}/fstab/compatible`]; return f; };
  {
    const f = fallback(); f.files['/fstab.qcom'] = 'malformed /system ext4 ro\n';
    add('file-real-parser-rejects-missing-fifth-field', f, { ...fallbackExpected, mounts: [], firstStage: [] });
  }
  {
    const f = fallback(); delete f.files['/fstab.qcom'];
    add('missing-file-no-host-fallback', f, { mounts: [], branch: 'fallback-first', parserCount: 0, file: null });
  }
  for (const prefix of ['/odm/etc/fstab.', '/vendor/etc/fstab.', '/fstab.']) {
    const f = fallback(); f.files['/proc/cmdline'] = 'androidboot.fstab_suffix=suffix androidboot.hardware=qcom androidboot.hardware.platform=platform';
    for (const p of ['/odm/etc/fstab.', '/vendor/etc/fstab.', '/fstab.'].slice(['/odm/etc/fstab.', '/vendor/etc/fstab.', '/fstab.'].indexOf(prefix))) f.files[p + 'suffix'] = fallbackText;
    f.files['/odm/etc/fstab.platform'] = 'platform /wrong ext4 ro wait,first_stage_mount\n';
    add(`suffix-prefix-${prefix.split('/')[1] || 'root'}`, f, { ...fallbackExpected, file: prefix + 'suffix' });
  }
  {
    const f = fallback(); f.files['/proc/cmdline'] = 'androidboot.fstab_suffix=missing androidboot.hardware=qcom androidboot.hardware.platform=platform';
    f.files['/odm/etc/fstab.platform'] = 'platform /wrong ext4 ro wait,first_stage_mount\n';
    add('missing-suffix-files-fall-through-to-hardware-before-platform', f, fallbackExpected);
  }
  for (const precedence of ['dt', 'property', 'cmdline', 'platform']) {
    const f = fallback(); delete f.files['/fstab.qcom'];
    f.files['/proc/cmdline'] = precedence === 'platform' ? 'androidboot.hardware.platform=platform' : 'androidboot.hardware=cmdline';
    f.properties['ro.boot.hardware'] = precedence === 'dt' || precedence === 'property' ? 'property' : '';
    if (precedence === 'dt') f.files[`${DT_DIRECTORY}/hardware`] = 'dt\0';
    for (const value of ['dt', 'property', 'cmdline', 'platform']) f.files[`/fstab.${value}`] = fallbackText;
    add(`config-precedence-${precedence}`, f, { ...fallbackExpected, file: `/fstab.${precedence}` });
  }
  {
    const f = base(); f.files['/proc/cmdline'] += ' androidboot.android_dt_dir=/mock/android';
    for (const [key, value] of Object.entries(copy(f.files))) if (key.startsWith(DT_DIRECTORY)) { f.files[key.replace(DT_DIRECTORY, '/mock/android')] = value; delete f.files[key]; }
    for (const [key, value] of Object.entries(copy(f.dirs))) { f.dirs[key.replace(DT_DIRECTORY, '/mock/android')] = value; delete f.dirs[key]; }
    add('explicit-cmdline-android-dt-directory-override', f, dtExpected);
  }
  {
    const f = fallback(); f.files['/system/bin/recovery'] = 'ordinary fixture marker; never executed';
    f.files['/etc/recovery.fstab'] = 'recovery /recovery ext4 ro wait,first_stage_mount\n';
    add('recovery-presence-selects-recovery-fstab', f, { ...fallbackExpected, mounts: ['/recovery'], file: '/etc/recovery.fstab' });
  }
  {
    const f = fallback(); f.files['/system/bin/recovery'] = 'ordinary fixture marker; never executed';
    add('recovery-missing-fstab-does-not-select-normal-file', f, { ...fallbackExpected, mounts: [], firstStage: [], parserCount: 0, file: '/etc/recovery.fstab' });
  }
  for (const stage of ['pre', 'post', 'wrong-path']) {
    const f = fallback();
    if (stage === 'post') { f.post = true; f.postFiles[SKIP_PATH] = '/system\n'; }
    else f.files[stage === 'pre' ? SKIP_PATH : '/system_ext/etc/init/config/skip_mount.cfg'] = '/system\n';
    add(`skip-exact-path-${stage}`, f, { ...fallbackExpected, mounts: ['/system'],
      skipEnabledMounts: stage === 'wrong-path' ? ['/system'] : [],
      beforePostEnabled: stage === 'pre' ? [] : ['/system'] });
  }
  for (const suffix of [null, '_a']) {
    const f = base(); f.files[`${DT_DIRECTORY}/fstab/vendor/fsmgr_flags`] = 'wait,avb,slotselect\0';
    if (suffix) f.files['/proc/cmdline'] += ` androidboot.slot_suffix=${suffix}`;
    add(`slotselect-${suffix ?? 'missing'}`, f, suffix ? { ...dtExpected, sources: ['/dev/mock/vendor_a'] }
      : { ...fallbackExpected, parserCount: 3 });
  }
  if (new Set(cases.map(c => c.id)).size !== cases.length || cases.length > 80) throw new Error('Scenario name/count budget');
  return cases;
}

// Compiler entry/exit hooks and the memory-stream boundary share one bounded event order.
// This checks evidence topology only; it never accepts/rejects fstab text itself.
export function verifyParserEvents(result, scenario) {
  if (!Array.isArray(result.events) || result.events.length > 4096) throw new Error('Native event trace missing/budget');
  const spans = [], stack = [], streams = [];
  let entered = 0;
  for (const [position, event] of result.events.entries()) {
    if (!event || !Number.isSafeInteger(event.call) || event.call < 0 || event.call >= result.calls.length) throw new Error('Unbound native event');
    if (event.kind === 'enter') {
      if (event.call !== entered++ || stack.length >= 64) throw new Error('Native entry sequence/depth differs');
      spans.push({ name: result.calls[event.call], start: position, parent: stack.at(-1) ?? null });
      stack.push(event.call);
    } else if (event.kind === 'exit') {
      if (stack.pop() !== event.call || spans[event.call].end !== undefined) throw new Error('Unbalanced native source exit');
      spans[event.call].end = position;
    } else if (event.kind === 'dt-stream') {
      if (stack.at(-1) !== event.call || spans[event.call].name !== 'ReadFstabFromDt(parsed)'
        || event.stream !== streams.length || !Number.isSafeInteger(event.stream)) throw new Error('DT stream outside its parsed source attempt');
      streams.push({ position, call: event.call, index: event.stream });
    } else throw new Error('Unknown native event');
  }
  if (stack.length || entered !== result.calls.length || streams.length !== result.dtTextStreams.length
    || result.dtTextStreams.some(s => typeof s !== 'string' || !s.length || s.length > 65536)) throw new Error('Incomplete native source/stream trace');
  const children = index => spans.map((span, i) => ({ ...span, index: i })).filter(s => s.parent === index);
  const attempts = spans.map((span, i) => ({ ...span, index: i })).filter(s => s.name === 'ReadFstabFromDt(parsed)');
  const outcomes = scenario.expected.dtOutcomes;
  if (!Array.isArray(outcomes) || attempts.length !== outcomes.length) throw new Error('Missing DT attempt obligations');
  const defaults = spans.filter(s => s.name === 'ReadDefaultFstab');
  const fileWrappers = spans.map((s, i) => ({ ...s, index: i })).filter(s => s.name === 'ReadFstabFromFile');
  let assignedParsers = 0;
  attempts.forEach((attempt, index) => {
    const direct = children(attempt.index), text = direct.filter(s => s.name === 'ReadFstabFromDt(text)');
    const parser = direct.filter(s => s.name === 'ReadFstabFile'), generated = streams.filter(s => s.call === attempt.index);
    const generatedExpected = outcomes[index] !== 'generation-failed';
    if (!['parsed', 'parser-rejected', 'generation-failed'].includes(outcomes[index]) || text.length !== 1
      || parser.length !== Number(generatedExpected) || generated.length !== Number(generatedExpected)) throw new Error('DT generation versus parser evidence differs');
    if (generatedExpected && !(text[0].end < generated[0].position && generated[0].position < parser[0].start
      && parser[0].end < attempt.end)) throw new Error('Generated DT stream must precede its actual parser entry');
    assignedParsers += parser.length;
    if (scenario.expected.branch === 'fallback-first') {
      if (defaults.length !== 1 || (index === 0 ? attempt.end >= defaults[0].start : attempt.start <= defaults[0].start)) throw new Error('DT parser attempt crosses fallback/default boundary');
    }
    const expectedParent = scenario.expected.branch === 'dt-first' || scenario.expected.branch === 'fallback-first' && index === 0
      ? 'ReadFirstStageFstab' : 'ReadDefaultFstab';
    if (attempt.parent === null || spans[attempt.parent].name !== expectedParent) throw new Error('DT source attempt has incorrect parent entry');
    if (fileWrappers.some(file => attempt.end >= file.start)) throw new Error('DT parser attempts must finish before fallback file parsing');
  });
  for (const wrapper of fileWrappers) {
    if (wrapper.parent === null || spans[wrapper.parent].name !== 'ReadDefaultFstab') throw new Error('File wrapper has incorrect source parent');
    const parsers = children(wrapper.index).filter(s => s.name === 'ReadFstabFile');
    const expected = scenario.expected.file && own(scenario.fixture.files, scenario.expected.file) ? 1 : 0;
    if (parsers.length !== expected) throw new Error('File parser not bound to selected file wrapper');
    assignedParsers += parsers.length;
  }
  if (assignedParsers !== spans.filter(s => s.name === 'ReadFstabFile').length) throw new Error('Unbound native parser entry');
}

export function verifyNativeResult(result, scenario, noSkip) {
  const e = scenario.expected;
  if (result.schema !== 1 || result.sandbox !== true || result.ok !== true
    || !Array.isArray(result.entries) || result.entries.length > 64 || !Array.isArray(result.calls)
    || result.calls.length > 4096 || !Array.isArray(result.io) || result.io.length > 4096
    || !Array.isArray(result.dtTextStreams) || result.dtTextStreams.length > 4) throw new Error('Native result schema/budget');
  const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
  const mounts = !noSkip && e.skipEnabledMounts ? e.skipEnabledMounts : e.mounts;
  if (!same(result.entries.map(r => r.mountPoint), mounts)) throw new Error(`${scenario.id}: native mountpoint/order differs`);
  if (e.firstStage && !e.skipEnabledMounts && !same(result.entries.map(r => r.firstStage), e.firstStage)) throw new Error('Native first-stage flags differ');
  if (e.sources && !same(result.entries.map(r => r.source), e.sources)) throw new Error('Native slot update differs');
  const count = name => result.calls.filter(c => c === name).length;
  if (count('ReadFstabFile') !== e.parserCount || count('ReadFstabFromFile') !== (e.file ? 1 : 0)) throw new Error('Actual parser/file call count differs');
  verifyParserEvents(result, scenario);
  if (count('ReadFstabFromDt(parsed)') !== count('ReadFstabFromDt(text)')
    || result.calls.indexOf('ReadFstabFromDt(text)') < result.calls.indexOf('ReadFstabFromDt(parsed)')
    || e.file && result.calls.indexOf('ReadFstabFromFile') < result.calls.lastIndexOf('ReadFstabFromDt(text)')) throw new Error('DT generation/file append call order differs');
  if (e.branch === 'dt-first') {
    if (result.calls[0] !== 'ReadFirstStageFstab' || count('ReadDefaultFstab') !== 0
      || count('ReadFstabFromDt(parsed)') !== 1 || result.calls.indexOf('ReadFstabFile') < result.calls.indexOf('ReadFstabFromDt(text)')) throw new Error('Successful DT-only source call order differs');
    if (result.io.some(i => i.startsWith('fopen|') || i === 'access|/system/bin/recovery')) throw new Error('Successful DT branch touched fallback');
  } else if (e.branch === 'fallback-first') {
    const d = result.calls.indexOf('ReadDefaultFstab');
    if (result.calls[0] !== 'ReadFirstStageFstab' || count('ReadDefaultFstab') !== 1
      || count('ReadFstabFromDt(parsed)') !== 2 || result.calls.indexOf('ReadFstabFromDt(parsed)') > d
      || result.calls.lastIndexOf('ReadFstabFromDt(parsed)') < d) throw new Error('Fallback DT retry call order differs');
  } else if (e.branch === 'default') {
    if (result.calls[0] !== 'ReadDefaultFstab' || count('ReadFirstStageFstab') !== 0
      || count('ReadFstabFromDt(parsed)') !== 1) throw new Error('Direct default source entry differs');
  } else throw new Error('Unknown expected branch');
  if (e.file && !result.io.includes('fopen|' + e.file)) throw new Error('Selected native default file differs');
  if (noSkip && count('SkipMountingPartitions')) throw new Error('NO_SKIP_MOUNT unexpectedly executed skip source');
  if (!noSkip && e.skipEnabledMounts && !count('SkipMountingPartitions')) throw new Error('Skip source call absent');
  if (e.beforePostEnabled && !same(result.beforePost.map(r => r.mountPoint), noSkip ? e.mounts : e.beforePostEnabled)) throw new Error('Pre/post visibility differs');
  if (e.branch === 'dt-first' && !result.dtTextStreams.length) throw new Error('No generated DT text reached real parser');
  if (scenario.id === 'fstab-status-absent') {
    const r = result.entries[0];
    if (r.mountFlags !== 1 || r.fsOptions !== 'barrier=1,discard' || r.wait !== 1 || r.avb !== 1 || r.logical !== 0) throw new Error('Actual fs_mgr mount/manager flag parsing differs');
  }
  return { id: scenario.id, variant: noSkip ? 'NO_SKIP_MOUNT' : 'skip-enabled', passed: true,
    mounts, parserCalls: count('ReadFstabFile'), dtCalls: count('ReadFstabFromDt(parsed)'),
    branch: e.branch, nativeResultSha256: digest(JSON.stringify(result)) };
}
