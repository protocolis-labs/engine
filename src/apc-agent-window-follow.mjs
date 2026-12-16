// NEWTABAGENT36 (11 Nov 2026): the agent stage follows the one ordinary window a model's own link click opened, by the
// fast gear's own rule (NEWTAB36 A, src/apc-fast-drive.mjs followedWindow and phraseLink, called here, not copied), with a
// plain `navigate` the model could send itself. The agent loop imports this file lazily, only when a reply names a window
// that is not `earlier`; the drive CLI imports only the guard's op classes and the stage seed, statically, from
// src/apc-agent-window-state.mjs (re-exported here), so this file and its breakdown import load only when a window opened.
// A run whose clicks open no window sends exactly what it sent before.
//
// Nothing here touches a window. The owner reads a window a click opened, names it in the reply's `opened` and closes it
// (owner.mjs, takeOpenedPages; browser-kernel-playwright-runtime.mjs #closeOpenedPages): that is unchanged. `follow:true`
// (the path that keeps a popup with its opener and brings windows to the front) is never added; a click that asked for it
// is the owner's own business and gets no words here. Anything this file cannot decide is a decline: unknown never follows.
//
// The address comparison is followedWindow's own: `new URL(link.href, page).href === new URL(opened.url).href` (WHATWG
// serialisation: scheme and host lower-cased, a default port dropped, an empty path read as `/`, dot segments resolved).
// Nothing else is normalised: a fragment, an empty `#` or `?`, a trailing slash, the order of query parameters and a
// percent-encoding all count, and a window that was redirected (the owner reports where the window WENT, after it left
// about:blank) names another address than the link: each of those is `link_mismatch`, and nothing is followed. A window at
// the opener's own address (fragment aside: "Pop out", "Open in new window") would only reload the opener: `same_page`.
import { followedWindow, actRan, LOOK, AGENT_LOOK } from './apc-fast-drive.mjs';
import { elementsOf } from './pure/fast-surface.mjs';
import { routeWords } from './pure/fast-choice.mjs';
import { effectOf } from './pure/breakdown.mjs';

// The closed words a window that was not followed is counted under, in the order the rule checks them.
export const WINDOW_DECLINE_WORDS = Object.freeze(['several_windows', 'owner_follow', 'not_a_click', 'not_plain', 'not_last',
  'not_ok', 'not_http', 'download', 'page_state', 'engine_continued', 'plan_pending', 'page_moved', 'opener_text', 'no_time',
  'look_unavailable', 'link_mismatch', 'same_page']);
// The page-state guard's op classes and the stage seed (src/apc-agent-window-state.mjs, which the CLI imports statically).
export { WINDOW_LOOK_OPS, windowStateAct, windowStateSeed } from './apc-agent-window-state.mjs';
// Whether an act on the document RAN (re-check of 1e786fcc9): a refused act (an ambiguity, a not-found, a covered control: the
// fast gear's actRan says it did not run) sets no guard. Unknown counts as run: a reply that is missing or no object, an
// object without `ok: false`, a refused reply that still says input was delivered (activated, pressed, toggled, filled or
// dragged), and one that ended at the op's deadline (`op_deadline`: the act may have gone out).
const DELIVERED = ['activated', 'pressed', 'toggled', 'filled', 'dragged'];
export const windowActRan = reply => !object(reply) || reply.ok !== false || actRan(reply)
  || DELIVERED.some(key => reply[key] === true) || reply.code === 'op_deadline';
/** The guard from the loop's memory of the document ({seed, acts, over}): held when seeded, past its bound, or any act ran. */
export const windowStateHeld = memory => memory?.seed === true || memory?.over === true
  || (Array.isArray(memory?.acts) && memory.acts.some(windowActRan));
// A result the CLI's stepper-gears continuation changed after the model's batch (more engine acts may have run), and one
// after which a stopped plan is still waiting for its repair (the engine's navigate could be graded as that repair).
export const WINDOW_CONTINUED = Symbol.for('apc.newtabagent36.engineContinued');
export const WINDOW_PLAN_PENDING = Symbol.for('apc.newtabagent36.planPending');
// The one extra look, sent only when a window opened and every other guard holds: the fast gear's own look of links.
export const WINDOW_LOOK = Object.freeze({ ...LOOK[0] });
// The follow: the navigate the fast gear sends, then the agent stage's own look of the page it reached.
export const followCommands = url => [{ op: 'navigate', url }, ...AGENT_LOOK.map(command => ({ ...command }))];

// Only looks may come after the click in the batch (nothing that acts, waits or finishes).
const LOOKS_AFTER = new Set(['describe', 'read', 'find', 'extract', 'scan', 'help', 'status', 'screenshot', 'image', 'verify']);
// A clickPhrase is plain when it says nothing beyond these: the phrase alone names the control.
const PLAIN_KEYS = new Set(['op', 'phrase', 'pick', 'then', 'settle', 'dialog', 'confirm']);
// The receipt's own closed readings for "the page did not change" (src/pure/breakdown.mjs effectOf).
const STILL_EFFECTS = new Set(['nothing', 'unchanged', 'no_effect']);
// followedWindow's page-did-not-move pair, at the agent stage: there is no model digest of the page before a model's own
// click (its looks list no links, and a digest covers the whole model), so this rule's own still verdict (the owner's landing
// stamp absent on the click's reply and on the extra look, no navigation pending, the click's effect reading `nothing`, no
// `appeared`, and the same address before and after where both are known) decides; followedWindow is only reached when it holds.
// What each part sees (round 4, real Chrome, both drivers): the landing stamp and `navigating`, an opener that moved (a
// tab-under); the effect, a change inside the click receipt's own scope only (the control, its group or form, what it
// controls, live regions, a panel beside it; it reads `nothing` with scope "control" for a change elsewhere); `appeared`, the
// owner's page-wide comparison of the shown lines before and after the click (owner.mjs appearedSince, already on every
// activated click's reply), new visible text anywhere on the opener. Not seen: a change that adds no visible line (text only
// removed, an image, a style). The fast gear's digest does not see paragraph text either.
const STILL = 'agent-stage-still';

const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);
// POPUP0104: a pop-up APC kept open (kept: true) keeps its opener; navigating there would leave that link behind.
export const newWindows = reply => (Array.isArray(reply?.opened) ? reply.opened : [])
  .filter(window => object(window) && window.earlier !== true && window.kept !== true);
const http = url => { try { return ['http:', 'https:'].includes(new URL(url).protocol); } catch { return false; } };
const bare = url => { try { const parsed = new URL(url); parsed.hash = ''; return parsed.href; } catch { return null; } };
const landed = reply => reply?._landed !== undefined && reply._landed !== null && reply._landed !== false;

/** The batch's window, decided as far as the batch alone allows. null: no reply names a window (nothing changes).
 * Else `{ at, windows, decline }` (`at`: the command whose reply named the window), or `{ at, windows, look: true }` when
 * the one extra look is all that is left to decide. `state`: an act on this document came before the click (the guard);
 * `continued`: the batch's result was changed by an engine continuation after it; `pending`: a stopped plan still waits. */
export function windowCandidate({ executed = [], replies = [], state = false, continued = false, pending = false } = {}) {
  const named = replies.map((reply, index) => [index, newWindows(reply)]).filter(([, windows]) => windows.length > 0);
  if (!named.length) return null;
  const [at, windows] = named.at(-1), command = executed[at], reply = replies[at];
  const count = named.reduce((sum, [, list]) => sum + list.length, 0);
  const out = decline => ({ at, windows: count, decline });
  if (named.length > 1) return out('several_windows');
  if (!object(command) || !object(reply)) return out('not_a_click');
  if (command.follow !== undefined || reply.followed !== undefined || reply.handedBack !== undefined) return out('owner_follow');
  if (command.op !== 'clickPhrase' || typeof command.phrase !== 'string' || !command.phrase.trim()) return out('not_a_click');
  if (Object.keys(command).some(key => !PLAIN_KEYS.has(key))) return out('not_plain');
  if (executed.some(other => other?.op === 'finish') || executed.slice(at + 1).some(other => !LOOKS_AFTER.has(other?.op))) return out('not_last');
  if (reply.ok !== true) return out('not_ok');
  if (windows.length !== 1 || (Array.isArray(reply.held) && reply.held.length > 0)) return out('several_windows');
  if (typeof windows[0].url !== 'string' || !http(windows[0].url)) return out('not_http');
  if (reply.download !== undefined || reply.downloads !== undefined) return out('download');
  if (state) return out('page_state');
  if (continued) return out('engine_continued');
  if (pending) return out('plan_pending');
  if (landed(reply) || reply.navigating === true || !STILL_EFFECTS.has(effectOf(reply))) return out('page_moved');
  // (round 4 review, item 1) a decline that rests ONLY on the owner's `appeared` (new visible text on the opener, the click's
  // own receipt still) is counted under its own word, so the live count says how often that guard alone declined.
  if (typeof reply.appeared === 'string') return out('opener_text');
  return { at, windows: count, look: true };
}

/** The window's address to navigate to, or a closed decline word, from the click and the one extra look of the page. */
export function windowTarget({ command, reply, look } = {}) {
  const model = look?.model;
  if (!object(look) || look.ok !== true || !object(model) || typeof model.url !== 'string' || !http(model.url)) return { decline: 'look_unavailable' };
  if (landed(look) || (typeof reply?.page?.url === 'string' && reply.page.url !== model.url)) return { decline: 'page_moved' };
  // The fast gear's own listing of the page's controls, with the page itself as home (a link to another site is not listed).
  // NEWTABSTD36: phraseLink counts only the CLICK rows whose label is the phrase, so the look is listed with every activation,
  // no field (a field row is never a CLICK) and only the links whose own listed label (elementsOf's, one link at a time) is the
  // phrase under routeWords: every control with that label reaches phraseLink, a same-label button still blocks and a twin
  // still counts, whatever the links' order (the owner's ranker may reorder them) and wherever the 150-row cut would fall.
  const words = routeWords(command?.phrase);
  const named = (Array.isArray(model.links) ? model.links : []).filter(link =>
    elementsOf({ model: { links: [link] }, startUrl: model.url }).some(row => routeWords(row.label) === words));
  const elements = elementsOf({ model: { ...model, fields: [], links: named }, startUrl: model.url });
  const url = followedWindow({ op: 'CLICK', command, reply, element: null, elements, pageUrl: model.url,
    digestBefore: STILL, digestAfter: STILL, here: true });
  if (!url) return { decline: 'link_mismatch' };
  return bare(url) === bare(model.url) ? { decline: 'same_page' } : { url };
}

// The closed lines the model reads. The address is the one the engine navigated to; no page text is added.
export const followedLine = (url, ok) => ok
  ? `APC followed the window this click opened: navigate ${url} → ok. This session now reads that page; \`back\` returns to the page you clicked on.`
  : `APC followed the window this click opened: navigate ${url} → NOT DONE. Read its reply below before you act.`;
// (review A, finding 2) a fact, no instruction. When the click's own page moved (page_moved), "still on the page that was
// clicked" would not be true: the line then says only that the session did not move to the window. Round 4: the same for a
// window named on a reply that is no click (not_a_click: a key, a look, the model's own navigate or back after a window came
// late), where nothing may have been clicked and the session may have moved by that very command. Round 4 review, item 2: the
// same where a later command of the batch (not_last), a second window's click (several_windows) or the engine's continuation
// (engine_continued) may have moved the session; opener_text is page_moved's own split.
const MOVED_WORDS = new Set(['page_moved', 'opener_text', 'not_a_click', 'not_last', 'several_windows', 'engine_continued']);
export const declinedLine = (count, word = null) => `${count > 1 ? 'Those windows were' : 'That window was'} read and closed by APC; `
  + (MOVED_WORDS.has(word) ? `this session did not move to ${count > 1 ? 'them' : 'it'}.` : 'this session is still on the page that was clicked.');

/** The record's closed counts (numbers and closed words only). */
export function windowReceipt(state = null) {
  const out = state ?? { opened: 0, followed: 0, notDone: 0, declined: {} };
  return { count(windows) { out.opened += windows; },
    followed(ok) { if (ok) out.followed++; else out.notDone++; },
    declined(word) { if (WINDOW_DECLINE_WORDS.includes(word)) out.declined[word] = (out.declined[word] ?? 0) + 1; },
    value: () => out };
}
