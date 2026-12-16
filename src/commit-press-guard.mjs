// COMMITNEAR34 (FC-0303): the ONE commit guard, at the last moment.
//
// An activation whose phrase is a commit phrase (src/pure/commit-phrase.mjs), or a submit/send that is about to press
// a control the request did not name, runs in a commit context. The press that follows names its chosen control
// (withCommitTarget). Every input the operation then delivers passes through the input boundary
// (src/apc-input-fence.mjs: the devices' press methods; src/apc-recipe-input.mjs: protocol and driver dispatches), and
// there — after scrolling, waiting and every press preparation, immediately before the input is sent — commitGate
// reads the chosen control's accessible name fresh from the browser's accessibility tree (src/commit-ax-name.mjs) and
// lets the input through only when:
//   - a commit phrase names it (the rule's `exact`), or
//   - for a submitter the request did not name, the name is no destructive, financial or confirming act (`strict`).
// A name that cannot be read (detached, replaced, no browser tree) refuses. Nothing earlier ever allows a commit
// press: earlier checks only refuse sooner. The refusal is recorded on the activation (commitRefusal) so its reply
// says why nothing was pressed.
// Outside a commit context every input passes untouched, synchronously (main's timing).
import { AsyncLocalStorage } from 'node:async_hooks';
import { commitPhraseRule } from './pure/commit-phrase.mjs';
import { commitAXName, commitAXNameAndRole } from './commit-ax-name.mjs';
import { firefoxCommitElement } from './commit-ax-name-firefox.mjs'; // OFFFILL1112

const store = new AsyncLocalStorage();

/** Runs `work` in a commit context for `phrase` when it is a commit phrase; otherwise as it is. */
export function withCommitPhrase(phrase, work) {
  if (typeof phrase !== 'string' || commitPhraseRule({ op: 'commit', phrase }).commit !== true) return work();
  const at = store.getStore();
  // A nested activation (a retry, a grid's look, a fold's page spelling) keeps the activation's outcome.
  return store.run({ mode: 'phrase', phrase, target: null, ...(at?.navigation ? { navigation: true, navigationPhrase: at.navigationPhrase } : {}), outcome: at?.outcome ?? { refusal: null } }, work);
}

/** Runs `work` in a context where a submitter the request did not name may not be a commit act. */
export function withCommitSubmitter(work) {
  const at = store.getStore();
  return store.run({ mode: 'submitter', phrase: null, target: null, ...(at?.navigation ? { navigation: true, navigationPhrase: at.navigationPhrase } : {}), outcome: at?.outcome ?? { refusal: null } }, work);
}

/** Holds every press to a browser navigation role, and retains the phrase rule when applicable. */
export function withCommitNavigation(phrase, work) {
  const at = store.getStore();
  const navigationPhrase = typeof phrase === 'string' && commitPhraseRule({ op: 'commit', phrase }).commit === true
    ? phrase : at?.navigationPhrase;
  return store.run({ mode: at?.mode ?? 'navigation', phrase: at?.phrase ?? null, target: null,
    navigation: true, navigationPhrase, outcome: at?.outcome ?? { refusal: null } }, work);
}

/** Runs `work` outside any enclosing commit context (used by custody-gated widget activation so a verification-box
 * tick run inside a commit phrase's press is not mistaken for the commit press itself). */
export function withoutCommit(work) {
  return store.getStore() ? store.run(undefined, work) : work();
}

/** Names the control the press inside `work` is for (a no-op outside a commit context). */
export function withCommitTarget(target, work) {
  const at = store.getStore();
  if (!at) return work();
  return store.run({ ...at, target }, work);
}

/** In a commit context whose press has not yet named this control. */
export function commitTargetNeeded(target) {
  const at = store.getStore();
  return !!at && at.target !== target;
}

/** In a commit context at all. */
export function commitActive() { return !!store.getStore(); }

/** Whether the current activation carries the navigation role constraint. */
export function commitNavigationActive() { return store.getStore()?.navigation === true; }

/** In a commit-PHRASE context (OFFFILL1112: a driver click of the account lane is held there, and only there is Firefox's name read). */
export function commitPhraseActive() { return store.getStore()?.mode === 'phrase'; }

/** The refusal the guard recorded for the current activation, or null. */
export function commitRefusal() { return store.getStore()?.outcome.refusal ?? null; }

const PRESS_KEYS = /^(?:enter|numpadenter|space|spacebar| )$/iu;
// KEYS (0.10.5 row 2): a combination ("Meta+Enter", "Control+S") is a press too: a key a control declares can be its
// commit (main, 19 Nov 18:26Z, 4: every combination but Shift+Tab). One key alone is a press only as Enter or Space.
const COMBINATION = /[^+\s]\s*\+\s*\S/u;
const SHIFT_TAB = /^\s*shift\s*\+\s*tab\s*$/iu;
// Which device calls deliver a press: a mouse button, a key that activates (Enter, Space, a combination), a tap.
function isPress(name, args) {
  if (name === 'click' || name === 'dblclick' || name === 'tap') return true;
  if (name === 'down' || name === 'press') {
    if (typeof args?.[0] !== 'string') return name === 'down';
    return PRESS_KEYS.test(args[0]) || (COMBINATION.test(args[0]) && !SHIFT_TAB.test(args[0]));
  }
  return false;
}

async function decide(at) {
  if (at.navigation && at.outcome.refusal) {
    const refusal = at.outcome.refusal;
    return Object.assign(new Error(`commit guard: ${refusal.reason}`), { code: 'commit_guard_refused', refusal });
  }
  const refuse = (reason, label = null, timedOut = false) => {
    const refusal = Object.freeze({ reason, ...(typeof label === 'string' ? { label: label.trim().slice(0, 96) } : {}),
      ...(timedOut === true ? { timedOut: true } : {}) }); // (OFFFILL1112: the name was not read in time)
    at.outcome.refusal ??= refusal;
    return Object.assign(new Error(`commit guard: ${reason}${typeof label === 'string' ? ` (${label.slice(0, 96)})` : ''}`),
      { code: 'commit_guard_refused', refusal });
  };
  // A submit that sends with no control of its own (Enter in its box) names none: nothing to hold it to.
  if (at.mode === 'submitter' && !at.navigation && !at.target) return null;
  if (!at.target && !at.navigation) return refuse('commit_target_unknown');
  let name;
  const read = {}; // (OFFFILL1112: told `timedOut` by a Firefox read that ran out of time)
  if (at.navigation) {
    const ax = await commitAXNameAndRole(at.target, { detail: read });
    const known = new Set(['link', 'tab', 'menuitem', 'button', 'checkbox', 'radio', 'switch', 'option', 'textbox', 'generic']);
    const role = known.has(ax?.role) ? ax.role : (typeof ax?.role === 'string' && ax.role ? 'other' : 'unknown');
    if (!['link', 'tab', 'menuitem'].includes(role)) {
      const error = refuse('role_not_navigation');
      const refusal = Object.freeze({ reason: 'role_not_navigation', role });
      if (at.outcome.refusal === error.refusal) at.outcome.refusal = refusal;
      error.refusal = refusal;
      return error;
    }
    name = ax.name;
    if (at.navigationPhrase) {
      if (typeof name !== 'string') return refuse('commit_name_unread', null, read.timedOut === true);
      if (commitPhraseRule({ op: 'exact', phrase: at.navigationPhrase, name }).exact !== true) return refuse('commit_near_match', name);
    }
    if (at.mode === 'navigation') return null;
  } else name = await commitAXName(at.target, { detail: read });
  if (typeof name !== 'string') return refuse('commit_name_unread', null, read.timedOut === true);
  if (at.mode === 'phrase') {
    return commitPhraseRule({ op: 'exact', phrase: at.phrase, name }).exact === true ? null : refuse('commit_near_match', name);
  }
  return commitPhraseRule({ op: 'strict', phrase: name }).strict === true ? refuse('commit_unnamed', name) : null;
}

/**
 * The guard at the input boundary. `name`/`args`: a device method and its arguments, or name 'dispatch' (a protocol
 * or driver dispatch, every one of which is held). Null when nothing is to be checked (no commit context, or a device
 * call that delivers no press); else a promise of null (deliver) or of the refusal's Error (deliver nothing).
 */
export function commitGate(name, args = []) {
  const at = store.getStore();
  if (!at) return null;
  if (name !== 'dispatch' && !isPress(name, args)) return null;
  // (A press let through is counted on the activation: a declared key is a later route only after a pointer route
  // that delivered nothing, rule B 4.)
  return decide(at).then(refused => {
    if (refused === null) at.outcome.pressed = (at.outcome.pressed ?? 0) + 1;
    return refused;
  }, error => error);
}

/**
 * OFFFILL1112 (ruling 120): the guard for a press the DRIVER delivers itself. On the account lane (Firefox) a control is
 * a driver element: its own click or key, and the page's mouse, pass no guarded device, so the guard never ran there.
 * In a commit-phrase context, with `element` a driver element of a Firefox page, this is commitGate for one press: the
 * chosen control's name read fresh, the same decision. Null (nothing to check here) in every other case: outside a
 * phrase context (a submit's and a navigation's presses are as they were), and for any other element (the Chrome
 * lane's inputs are held at their devices).
 */
export function commitDriverGate(element) {
  const at = store.getStore();
  if (!at || at.mode !== 'phrase' || firefoxCommitElement(element) === null) return null;
  return commitGate('click');
}

/**
 * The same, as the press code asks it (through the global below, so a press function compiled on its own still reaches
 * it): null at once when there is nothing to check (no promise, no extra turn: every other press is sent exactly as it
 * was), else a promise of null (send the input) or of the press's reply when the guard refused (nothing is sent).
 */
export function commitDriverRefusal(element) {
  const gate = commitDriverGate(element);
  if (gate === null) return null;
  return gate.then(refused => {
    if (!refused) return null;
    const reason = typeof refused.refusal?.reason === 'string' ? refused.refusal.reason : 'commit_name_unread';
    return { activated: false, forced: false, refused: reason, reason };
  });
}

/** How many presses the guard has let through in the current activation (0 outside a commit context). */
export function commitPressCount() { return store.getStore()?.outcome.pressed ?? 0; }

globalThis[Symbol.for('apc.commitnear34.guard')] ??= Object.freeze({ withCommitPhrase, withCommitSubmitter, withCommitNavigation, withCommitTarget,
  withoutCommit, commitTargetNeeded, commitActive, commitNavigationActive, commitRefusal, commitGate, commitPressCount, commitPhraseActive, commitDriverGate, commitDriverRefusal });
