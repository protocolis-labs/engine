// KNOWLEDGE32: the one designated home of what the engine learns. The env or setting comes from src/apc-paths.mjs, the rule
// that decides whether this process may use it from the failure log's pure policy (so the log and the stores can never
// disagree about what a field run is), and the disk checks from src/apc-knowledge-root.mjs. This adapter joins them for
// the stores outside the log: memory and rules, capabilities, procedures. Unset, it answers the state root without
// resolving anything else: every store stays exactly where it always was.
import { homedir } from 'node:os';
import path from 'node:path';
import { knowledgeScopeRoot, requestedKnowledgeRoot, resolveApcPaths, resolveApcSettingsPath } from './apc-paths.mjs';
import { testRunnerProcess } from './apc-failure-client.mjs';
import { KNOWLEDGE_STORES, knowledgeChainProblemAt, knowledgeFacts, knowledgeChainProblem, openCheckedKnowledgeDirectory, physicallyInside } from './apc-knowledge-root.mjs';
export { KNOWLEDGE_STORES };
import { createKnowledgeGuard } from './apc-knowledge-guard.mjs';
import { canonicalFailureRoot, failureLogDirectoryOf, failureRootPathAllowed, knowledgeRootDecision } from './pure/failure-log-policy.mjs';

const DEFAULT_PLACE = Object.freeze({ state: 'default', source: 'default', reason: null, root: null, requested: null, knowledgeRoot: null, facts: null });
const homeOf = env => env.HOME || env.USERPROFILE || homedir();
const REFUSED_PLACE = Object.freeze({ ...DEFAULT_PLACE, state: 'refused', reason: 'unreadable' });
// A caller may hand over the loader: a harness owner with its own state root never needed settings to start, so a settings
// file that does not parse must not stop it here either. Without the setting the env can still ask; nothing else changes.
const settingsOf = settings => { if (typeof settings !== 'function') return settings ?? {}; try { return settings() ?? {}; } catch { return {}; } };

/**
 * The decision for this process: `default`, `active`, `isolated` (a harness, a test or a folder override) or `refused`,
 * with `reason`. `knowledgeRoot` and `facts` are what it was made from: hand them to the log and the process holds one root.
 */
export function knowledgePlace({ env = process.env, settings = {}, platform = process.platform, home = homeOf(env), nodeTest = testRunnerProcess(env) } = {}) {
  const loaded = settingsOf(settings);
  if (requestedKnowledgeRoot({ env, settings: loaded }) === null) return DEFAULT_PLACE;
  const clean = { ...env };
  for (const name of ['EXP239_STATE_ROOT', 'APC_STATE_ROOT', 'EXP239_SESSIONS_ROOT']) delete clean[name];
  const defaults = resolveApcPaths({ env: clean, platform, home, settings: loaded, layoutDecisions: new Map() });
  // The run's own folder goes in physically resolved, so an alias of the root cannot carry it inside (the log compares it).
  const knowledgeRoot = loaded?.engine?.knowledgeRoot ?? null, facts = knowledgeFacts({ env, knowledgeRoot, dir: failureLogDirectoryOf(env) });
  return { ...knowledgeRootDecision({ env, platform, home, nodeTest, knowledgeRoot, knowledgeFacts: facts,
    defaultStateRoot: defaults.stateRoot, defaultSessionsRoot: defaults.cliSessionsRoot }), knowledgeRoot, facts };
}
const placeOf = options => { try { return knowledgePlace(options); } catch { return REFUSED_PLACE; } };

/**
 * The base the knowledge stores' scopes hang from (the owner, and every reader in another process: inventory, forget,
 * status): the state root unless a knowledge root is active for a field run. A refused root falls back to the state
 * root. Null only for a run whose own state root lies inside the root it may not touch, physically.
 */
export function knowledgeMemoryRoot({ stateRoot, env = process.env, settings = {}, platform = process.platform, home = homeOf(env), nodeTest } = {}) {
  const place = placeOf({ env, settings, platform, home, ...(nodeTest === undefined ? {} : { nodeTest }) });
  if (place.state === 'active') return place.root;
  // A fallback inside the root the run may not touch (isolated) or that was refused is no fallback: nothing of this run is written.
  return physicallyInside(stateRoot, place.requested) ? null : stateRoot;
}

/**
 * What the engine would refuse about this path as a root, before anything is written: `{ problem, at }`. Reads only. A path
 * that does not exist yet is judged by its nearest existing ancestor. The env plays no part: this judges the path given.
 */
export function knowledgeRootProblem(value, { env = process.env, platform = process.platform, home = homeOf(env) } = {}) {
  const facts = knowledgeFacts({ env: { APPDATA: env.APPDATA }, knowledgeRoot: value, home });
  if (facts === null || facts.root === null || !failureRootPathAllowed(facts.root, { env, platform, home })) return { problem: 'path', at: value };
  return facts.custody === null ? { problem: null, at: null } : { problem: facts.custody, at: knowledgeChainProblemAt(facts.root).at ?? value };
}
/** The designated root as the readers must carry it: the active root, or null. Never inferred from unequal paths. */
export function knowledgeDesignatedRoot({ env = process.env, settings = {}, ...options } = {}) {
  const place = placeOf({ env, settings, ...options });
  return place.state === 'active' ? place.root : null;
}
/** The scope the stores open: `sessionScopeRoot` itself unless the run is a field run with an active root. */
export function knowledgeMemoryScope({ stateRoot, sessionScopeRoot, ...options } = {}) {
  const memoryRoot = knowledgeMemoryRoot({ stateRoot, ...options });
  if (memoryRoot === stateRoot) return sessionScopeRoot;
  return memoryRoot === null ? null : knowledgeScopeRoot({ knowledgeHome: memoryRoot, stateRoot, sessionScopeRoot });
}

/**
 * An owner's one reading of the root, for its whole life, from the setting or the env. `refused` says the session may not
 * start: `overlap`, a run whose own state root lies inside the root it may not touch. The stores' directories are opened
 * here, 0700, before any store writes; `guard` is what a store calls again before writing. A store directory below the root
 * refused makes every store AND the log fall back together (the log reads these facts), with the reason in `place`.
 */
export function openOwnerKnowledge({ stateRoot, sessionScopeRoot, settings, env = process.env, platform = process.platform, home = homeOf(env), nodeTest } = {}) {
  const place = placeOf({ env, settings, platform, home, ...(nodeTest === undefined ? {} : { nodeTest }) });
  const unmoved = { refused: null, place, scope: sessionScopeRoot, guard: null, held: { knowledgeRoot: place.knowledgeRoot, facts: place.facts } };
  // A fallback must be independent of the root it may not touch: a state root or a default log inside the requested root is no fallback.
  const overlaps = () => [stateRoot, canonicalFailureRoot({ env, platform, home })].some(folder => physicallyInside(folder, place.requested));
  if (place.state === 'isolated') return overlaps() ? { refused: 'overlap' } : unmoved;
  if (place.state === 'refused') return overlaps() ? { refused: 'overlap' } : unmoved;
  if (place.state !== 'active') return unmoved;
  const scope = knowledgeScopeRoot({ knowledgeHome: place.root, stateRoot, sessionScopeRoot, platform });
  const parts = path.relative(place.root, scope);
  const leafParts = leaf => {
    const original = path.relative(place.root, path.resolve(leaf));
    if (!original || original.startsWith('..') || path.isAbsolute(original)) throw Object.assign(new Error('knowledge root refused: outside'), { code: 'EACCES', knowledgeReason: 'outside' });
    return original;
  };
  // The guard a store calls before writing: the store roots, and the leaf directory it is about to write under.
  const open = leaf => {
    if (leaf === undefined) for (const store of KNOWLEDGE_STORES) openCheckedKnowledgeDirectory(place.root, parts, store);
    if (leaf !== undefined) {
      // Opened by its ORIGINAL name: every component of that name must be a real directory under the root, so a link inside
      // the root (a leaf pointing elsewhere in it) is refused rather than resolved away. The names can only refuse: what is
      // not named below the root never opens, and what is named there is a chain of real directories.
      openCheckedKnowledgeDirectory(place.root, leafParts(leaf));
    }
  };
  try { open(); }
  catch (error) {
    const reason = error?.knowledgeReason ?? 'unreadable';
    if (overlaps()) return { refused: 'overlap' };
    return { ...unmoved, place: { ...place, state: 'refused', reason, root: null }, held: { knowledgeRoot: place.knowledgeRoot, facts: { ...place.facts, custody: reason } } };
  }
  const guard = createKnowledgeGuard(leaf => {
    const reason = knowledgeChainProblem(place.root);
    if (reason !== null) throw Object.assign(new Error('knowledge store closed'), { knowledgeReason: reason });
    open(leaf);
  }, leaf => { if (leaf !== undefined) leafParts(leaf); });
  return { ...unmoved, scope, guard, held: { ...unmoved.held, guard } };
}
