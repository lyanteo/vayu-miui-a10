export const CASES = Object.freeze([
  { id: 'shared-root-failure', rootFail: true },
  { id: 'apex-propagation-failure', apexFail: true },
  { id: 'apex-absent', apex: 'absent' },
  { id: 'apex-directory-only', apex: 'directory' },
  { id: 'independent-non-updatable' },
  { id: 'property-absent', property: -1 },
  { id: 'updatable-recovery', property: 1, recovery: true },
  { id: 'updatable-two-namespaces', property: 1 },
  { id: 'unshare-failure', property: 1, unshareFail: true },
  { id: 'setns-failure', property: 1, setnsFail: true },
  { id: 'bootstrap-open-failure-flat', openFail: 1 },
  { id: 'default-open-failure-flat', openFail: 2 },
  { id: 'bootstrap-id-failure-flat', linkFail: 1 },
  { id: 'default-id-failure-flat', linkFail: 2 },
  { id: 'bootstrap-open-failure-updatable', property: 1, openFail: 1 },
  { id: 'default-open-failure-updatable', property: 1, openFail: 2 },
  { id: 'bootstrap-id-failure-updatable', property: 1, linkFail: 1 },
  { id: 'default-id-failure-updatable', property: 1, linkFail: 2 },
  { id: 'shared-default-flags', mode: 'shared' },
  { id: 'shared-recursive-flags', mode: 'shared', recursive: true },
  { id: 'private-default-flags', mode: 'private' },
  { id: 'private-recursive-flags', mode: 'private', recursive: true },
].map(value => Object.freeze({ mode: 'setup', apex: 'mount', rootFail: false, apexFail: false,
  property: 0, recovery: false, openFail: 0, linkFail: 0, unshareFail: false, setnsFail: false,
  recursive: false, ...value })));

export function caseArgs(c) {
  return [c.mode, c.apex, +c.rootFail, +c.apexFail, c.property, +c.recovery,
    c.openFail, c.linkFail, +c.unshareFail, +c.setnsFail, +c.recursive].map(String);
}

// Independent expected event contract. These are model outcomes, never observed kernel behavior.
export function expectedResult(c) {
  const events = []; let fatal = false, result = true, namespace = 3101, opens = 0, links = 0;
  const fds = [-1, -1], ids = ['', ''];
  const log = (level, text) => events.push(`log:${level}:${text}`);
  const propagation = (where, type, recursive, failed) => {
    events.push(`mount:${where}:${type}:${+recursive}:${failed ? -1 : 0}`);
    if (failed) log('ERROR', `Failed to change propagation type to ${type}`);
    return !failed;
  };
  const save = slot => {
    const fd = ++opens === c.openFail ? -1 : 10 + opens - 1;
    events.push(`open:/proc/self/ns/mnt:524288:${fd}`);
    if (fd < 0) log('ERROR', 'Cannot open fd for current mount namespace');
    events.push(`fd.reset:${slot}:-1:${fd}`); fds[slot] = fd;
    const id = ++links === c.linkFail ? '' : `mnt:[${namespace}]`;
    events.push(`readlink:/proc/self/ns/mnt:${id}`);
    if (!id) log('ERROR', 'Failed to read namespace ID');
    ids[slot] = id;
  };
  if (c.mode !== 'setup') {
    result = propagation('/probe', c.mode, c.recursive, false);
  } else {
    result = propagation('/', 'shared', true, c.rootFail);
    if (result) result = propagation('/apex', 'private', false, c.apexFail || c.apex !== 'mount');
    if (result) {
      save(0); events.push(`property:updatable:${c.property}`);
      if (c.property === 1) events.push(`recovery:${+c.recovery}`);
      if (c.property === 1 && !c.recovery) {
        events.push(`unshare:131072:${c.unshareFail ? -1 : 0}`);
        if (c.unshareFail) { result = false; log('ERROR', 'Cannot create mount namespace'); }
        else {
          namespace = 3102; save(1); events.push(`fd.get:0:${fds[0]}`);
          const failed = c.setnsFail || fds[0] < 0;
          events.push(`setns:${fds[0]}:131072:${failed ? -1 : 0}`);
          if (failed) { result = false; log('ERROR', 'Cannot switch back to bootstrap mount namespace'); }
          else namespace = 3101;
        }
      } else save(1);
      if (result) log('INFO', 'SetupMountNamespaces done');
    }
    if (!result) { fatal = true; log('FATAL', 'SetupMountNamespaces failed'); }
    else events.push('InitializeSubcontexts', 'ActionManager::GetInstance', 'ServiceList::GetInstance', 'LoadBootScripts');
  }
  return { schema: 1, sandbox: true, result, fatal, fds, ids, currentNamespace: namespace, events };
}

export function validateResult(value, c) {
  if (JSON.stringify(value) !== JSON.stringify(expectedResult(c))) throw new Error(`Native event/result contract differs: ${c.id}`);
  return true;
}
