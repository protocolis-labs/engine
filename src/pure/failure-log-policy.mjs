// Pure placement decisions. Filesystem ownership/link checks belong to adapters.
const present = (env, key) => Object.hasOwn(env, key) && env[key] !== undefined;
export function normalizeFailurePath(value, platform = 'linux') {
  if (typeof value !== 'string' || !value || /[\u0000-\u001f]/u.test(value)) return null;
  const windows = platform === 'win32';
  const text = windows ? value.replace(/\\/gu, '/') : value;
  if (!(windows ? /^(?:[A-Za-z]:\/|\/\/[^/]+\/[^/]+)/u : /^\//u).test(text)) return null;
  const drive = windows && /^[A-Za-z]:/u.test(text) ? text.slice(0, 2).toLowerCase() : '';
  const prefix = drive ? `${drive}/` : text.startsWith('//') ? '//' : '/';
  const stack = [];
  for (const part of text.slice(drive.length).split('/')) {
    if (!part || part === '.') continue;
    if (part === '..') stack.pop(); else stack.push(part);
  }
  const result = prefix + stack.join('/');
  return windows ? result.toLowerCase() : result;
}
export const FAILURE_LOG_DIRECTORY = 'failure-log.noindex';
export function canonicalFailureRoot({ env = {}, platform = 'linux', home = '', knowledgeRoot = null } = {}) {
  // KNOWLEDGE32: a root `knowledgeRootDecision` made active holds the whole log. Anything else is the per-OS place.
  if (knowledgeRoot !== null) return normalizeFailurePath(`${knowledgeRoot}/${FAILURE_LOG_DIRECTORY}`, platform);
  const h = normalizeFailurePath(home, platform);
  if (!h) return null;
  const root = platform === 'darwin' ? `${h}/Library/Application Support/apc`
    : platform === 'win32' ? `${normalizeFailurePath(env.LOCALAPPDATA, platform) ?? `${h}/AppData/Local`}/apc`
      : `${normalizeFailurePath(env.XDG_STATE_HOME, platform) ?? `${h}/.local/state`}/apc`;
  return normalizeFailurePath(`${root}/${FAILURE_LOG_DIRECTORY}`, platform);
}
/** The folders a failure root may not lie in, as named; `failureRootPathAllowed` reads them, and so does an adapter that can ask the disk. */
export function failureFencedFolders({ platform = 'linux', home = '', env = {} } = {}) {
  const h = normalizeFailurePath(home, platform), appdata = normalizeFailurePath(env.APPDATA, platform);
  return [...(h ? ['SYNC', 'Library/Mobile Documents', 'Library/CloudStorage', 'Desktop', 'Documents'].map(p => `${h}/${p}`) : []), ...(appdata ? [appdata] : [])];
}
export function failureRootPathAllowed(root, { platform = 'linux', home = '', env = {} } = {}) {
  const normal = normalizeFailurePath(root, platform);
  if (!normal || /^(?:\/|[a-z]:\/|\/\/[^/]+\/[^/]+)$/u.test(normal)) return false;
  const fold = value => (platform === 'darwin' || platform === 'win32') ? value.toLowerCase() : value;
  const n = fold(normal);
  if (failureFencedFolders({ platform, home, env }).map(fold).some(p => n === p || n.startsWith(`${p}/`))) return false;
  if (normal.split('/').some(p => /^(?:dropbox(?:[ (].*)?|onedrive.*|google drive(?:[ (].*)?)$/iu.test(p))) return false;
  return true;
}
export function hasFailureHarnessMarker({ env = {}, platform = 'linux', defaultStateRoot, defaultSessionsRoot } = {}) {
  if (Object.keys(env).some(k => /^(?:APC_RUN_|H2H_)/u.test(k) && present(env, k))) return true;
  const same = (a, b) => {
    const x = normalizeFailurePath(a, platform), y = normalizeFailurePath(b, platform);
    return x !== null && y !== null && (platform === 'darwin' ? x.toLowerCase() === y.toLowerCase() : x === y);
  };
  for (const key of ['EXP239_STATE_ROOT', 'APC_STATE_ROOT']) if (present(env, key) && !same(env[key], defaultStateRoot)) return true;
  if (present(env, 'EXP239_SESSIONS_ROOT') && !same(env.EXP239_SESSIONS_ROOT, defaultSessionsRoot)) return true;
  return false;
}
// KNOWLEDGE32: the one designated home of what the engine learns. The root is written only by a positively classified
// field run. `knowledgeRoot` is the setting; APC_KNOWLEDGE_ROOT wins. `knowledgeFacts` is what an adapter found on disk:
// the physical path (ancestors resolved, any missing suffix kept) and a closed custody word, so an alias cannot pass for
// another path. default: neither is set, every store stays where it always was. active: `root` holds the stores.
// isolated: a harness, a test or a folder override asked, so for this process the root does not exist. refused: the root
// cannot be used, and the run falls back to today's place, with `reason` saying why. `requested` stays visible in every
// non-default state, so that a run's own folders can be kept out of it.
export function knowledgeRootDecision(input = {}) {
  const { env = {}, platform = 'linux', knowledgeRoot = null, nodeTest = false, knowledgeFacts = null } = input;
  const fromEnv = typeof env.APC_KNOWLEDGE_ROOT === 'string' && env.APC_KNOWLEDGE_ROOT.trim() !== '';
  const wanted = fromEnv ? env.APC_KNOWLEDGE_ROOT : knowledgeRoot;
  if (typeof wanted !== 'string' || wanted.trim() === '') return { state: 'default', source: 'default', reason: null, root: null, requested: null };
  const source = fromEnv ? 'env' : 'setting', requested = knowledgeFacts?.root ?? normalizeFailurePath(wanted, platform);
  const isolated = nodeTest || present(env, 'NODE_TEST_CONTEXT') ? 'test' : hasFailureHarnessMarker(input) ? 'harness' : present(env, 'APC_FAILURE_LOG_DIR') ? 'directory' : null;
  if (isolated !== null) return { state: 'isolated', source, reason: isolated, root: null, requested };
  const refused = requested === null || !failureRootPathAllowed(requested, input) ? 'path' : knowledgeFacts?.custody ?? null;
  if (refused !== null) return { state: 'refused', source, reason: refused, root: null, requested };
  return { state: 'active', source, reason: null, root: requested, requested };
}
/** A run's own log folder as the environment names it, or undefined: the one reader of that variable outside the writers. */
export const failureLogDirectoryOf = env => env?.APC_FAILURE_LOG_DIR;
/** Whether a path lies in or under a decision's requested root by its name (case-folded where the file system folds; `/` holds everything). */
export function insideKnowledgeRoot(value, decision, platform = 'linux') {
  const bare = text => ((platform === 'darwin' || platform === 'win32') ? text.toLowerCase() : text).replace(/\/+$/u, '');
  const path = normalizeFailurePath(value, platform), root = decision?.requested ?? null;
  return path !== null && root !== null && (bare(path) === bare(root) || bare(path).startsWith(`${bare(root)}/`));
}
export function failureLogPlacement(input = {}) {
  const { env = {}, platform = 'linux', home = '', controls = {}, nodeTest = false } = input;
  const knowledge = knowledgeRootDecision(input);
  const canonical = canonicalFailureRoot({ env, platform, home, knowledgeRoot: knowledge.root });
  const harness = hasFailureHarnessMarker(input);
  const partition = harness ? 'harness' : env.APC_FAILURE_LOG_DIR !== undefined ? 'dir' : 'canonical';
  const root = env.APC_FAILURE_LOG_DIR !== undefined ? normalizeFailurePath(env.APC_FAILURE_LOG_DIR, platform) : canonical;
  let runClass = harness ? ['dev', 'diagnostic', 'heldout'].includes(env.APC_RUN_CLASS) ? env.APC_RUN_CLASS : 'unclassified' : partition === 'canonical' ? 'field' : 'unclassified';
  // CORPUS33: a hosted tenant's session has a harness's state roots and its own log root: field class, template-only, no phrase sidecar.
  // Consent is exact, as APC_FAILURE_LOG's is below: only 'on' opts in; any other value, set or not, is the rollback.
  const corpusRollback = [env.APC_CLOUD_CORPUS, env.APC_SHAPE_SHARE].every(value => value !== 'on');
  if (!corpusRollback && harness && env.APC_HOSTED_TENANT === '1' && env.APC_FAILURE_LOG_DIR !== undefined) runClass = 'field';
  if (harness && (present(env, 'H2H_ALLOW_HELD_OUT') || /^H-/u.test(env.APC_RUN_TASK ?? ''))) runClass = 'heldout';
  const off = reason => ({ mode: 'off', partition, root, runClass, reason });
  if (env.APC_FAILURE_LOG === 'off') return off('env');
  if (controls.off === true) return off('control-off');
  if (present(env, 'APC_FAILURE_LOG') && !['on', 'off'].includes(env.APC_FAILURE_LOG)) return off('invalid_apc_failure_log');
  if ((nodeTest || present(env, 'NODE_TEST_CONTEXT')) && env.APC_FAILURE_LOG_DIR === undefined) return off('node_test');
  if (harness && env.APC_FAILURE_LOG_DIR === undefined) return off('harness_without_dir');
  if (env.APC_FAILURE_LOG_DIR !== undefined && (!failureRootPathAllowed(env.APC_FAILURE_LOG_DIR, input) || input.knowledgeFacts?.dirInside === true || insideKnowledgeRoot(input.knowledgeFacts?.dir ?? env.APC_FAILURE_LOG_DIR, knowledge, platform))) return off('invalid_dir');
  if (harness) return { mode: 'on', partition, root, runClass, reason: 'harness' };
  if (partition === 'dir') return { mode: 'on', partition, root, runClass, reason: 'dir' };
  if (env.APC_FAILURE_LOG === 'on' || controls.on === true) return { mode: 'on', partition, root, runClass, reason: env.APC_FAILURE_LOG === 'on' ? 'env' : 'control-on' };
  return { mode: 'on', partition, root, runClass, reason: 'default' };
}
// marker is data already checked by the synchronous client adapter. No trust is
// inferred from the marker's contents: rootChecks and runTokenPrivate must be true.
export function clientPlacement(input = {}) {
  const { env = {}, marker, markerValid = false, rootChecks = false, runToken, runTokenPrivate = false } = input;
  const placement = failureLogPlacement(input);
  if (env.APC_FAILURE_LOG === 'off' || input.controls?.off === true || (Object.hasOwn(env, 'APC_FAILURE_LOG') && !['on','off'].includes(env.APC_FAILURE_LOG))) return { ...placement, mode: 'off' };
  if (!hasFailureHarnessMarker(input)) return placement;
  const reject = reason => ({ ...placement, mode: 'off', reason });
  if (!markerValid || marker?.schema !== 'apc-failure-marker.v1' || !/^[0-9a-f]{16}$/u.test(marker?.token ?? '')) return reject('client_marker');
  if (!rootChecks || !failureRootPathAllowed(marker.dir, input) || input.knowledgeFacts?.markerDirInside === true || insideKnowledgeRoot(input.knowledgeFacts?.markerDir ?? marker.dir, knowledgeRootDecision(input), input.platform)) return reject('client_root');
  if (!runTokenPrivate || runToken !== marker.token) return reject('client_run_token');
  return { mode: 'on', partition: 'harness', root: normalizeFailurePath(marker.dir, input.platform), runClass: 'unclassified', reason: 'marker', token: marker.token };
}
