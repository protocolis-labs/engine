// Pure rules for a warm owner's liveness (see owner-liveness.spec.md beside this file): when the supervisor may call
// an owner hung, what a client does when the owner's socket is gone or goes away mid-answer, when a page op stops
// on a page whose renderer stopped answering, whether a restarted owner reopens its session's page and takes over its
// task contract, what the front door calls a session that does not answer, and whether a recorded supervisor pid is
// still that supervisor. No I/O, no globals, no clock: every time is passed in, every input comes in as plain JSON and
// every answer goes out as plain JSON (ownerLiveness). The golden vectors in
// tests/vectors/owner-liveness.vectors.json are the contract any implementation must pass (JS today; Rust → WASM later).

import { savedAddress } from './saved-address.mjs'; // EDGE-NAV K1a
const whole = value => Number.isSafeInteger(value);
const time = value => whole(value) && value >= 0;

// supervise: one tick of the supervisor's ping clock. An owner is hung only after it has answered nothing for
// hungAfterMs, counted from the first ping it left unanswered: an answer, however late, proves the process runs (a
// starved machine answers in seconds; a hung process never does). A tick that comes much later than its cadence says
// the supervisor itself was not running (the machine slept, or starved it too): the silence clock starts again then.
function supervise({ nowMs, lastTickAtMs = null, tickEveryMs, unansweredSinceMs = null, hungAfterMs, lagSlackMs }) {
  if (!time(nowMs) || !(lastTickAtMs === null || time(lastTickAtMs)) || !whole(tickEveryMs) || tickEveryMs < 1
    || !(unansweredSinceMs === null || time(unansweredSinceMs)) || !whole(hungAfterMs) || hungAfterMs < 1
    || !whole(lagSlackMs) || lagSlackMs < 0) return { error: 'bad_input' };
  const lagged = lastTickAtMs !== null && nowMs - lastTickAtMs > tickEveryMs + lagSlackMs;
  const since = unansweredSinceMs === null ? null : lagged ? nowMs : Math.min(unansweredSinceMs, nowMs);
  if (since === null) return { verdict: 'alive', unansweredSinceMs: null, lagged };
  const silentMs = nowMs - since;
  return { verdict: silentMs >= hungAfterMs ? 'hung' : 'waiting', unansweredSinceMs: since, silentMs, lagged };
}

// The errors that mean the socket is not served right now (no listener, the file gone, the owner went away under
// the connection) — what a restart looks like from outside. Anything else (a permission, a bad path) is not a restart.
const RESTART_ERRORS = new Set(['ECONNREFUSED', 'ENOENT', 'ECONNRESET', 'EPIPE', 'closed']);

// reconnect: what a client does when its connection fails. `stage` is 'connect' (nothing was sent) or 'sent' (the
// command was written and no answer came). Only a session whose supervisor runs is waited for: within the larger of
// the command's own bound and restartBoundMs (a restart measured 35–56 s on a loaded worker), retried every
// retryEveryMs. A command that was sent is sent again only when it cannot change the page (resendable); any other is
// never repeated — the client waits for the owner to be back, then says the browser restarted while it ran.
// The ops sent again once after a restart when the new owner's page is the one the op started on (`back`): they land
// on a page or read it (search, navigate, extract, scroll, waitFor, find, read, describe). Any other op may have acted
// (a press, a fill, a finish): never sent again.
const REPEAT_AFTER_RESTART = new Set(['search', 'navigate', 'extract', 'scroll', 'waitFor', 'find', 'read', 'describe']);
const pageKey = url => {
  if (typeof url !== 'string' || !/^https?:\/\//iu.test(url)) return null;
  try { const key = new URL(url); key.hash = ''; return key.href; } catch { return null; }
};
// A reply's address may be its projection (an act's receipt says the origin and the path: never the query, never the
// fragment, at most 512 characters): a start address with neither is compared by origin and path alone.
const pathKey = url => { try { const key = new URL(url); return `${key.origin}${key.pathname}`.slice(0, 512); } catch { return null; } };
const sameStart = (startUrl, url) => pageKey(startUrl) === pageKey(url)
  || (!/[?#]/u.test(startUrl) && pathKey(startUrl) !== null && pathKey(startUrl) === pathKey(url));
const RESTART_NOTE_LIMIT = 2_000;
// back: the owner is answering again after a restart under a sent op (`command`, the op's name: stage `sent`, `wait`),
// and its read-only status
// said where its page is (`page`: its address and whether the restart reopened it). Only an op of REPEAT_AFTER_RESTART,
// never sent again before (`resent`), on a reopened page (not blank) at the address the op started on (`startUrl`: the
// last address the caller saw; null when it saw none — a reopened page is then the one the owner it replaced saved,
// which is where the op started) is sent again once. Every other answer says what is known: the browser restarted
// while the op ran, where its page is now, never that the op did nothing, never why the old owner stopped.
// `restartNote`: what that status said of the restart (the new owner's note, said once: where the page was reopened,
// that what was typed or chosen on it was lost, that the task's conditions were lost with the old owner), or null.
// Every answer says it after its own words: the status that asked took it, and nothing else will say it.
function back({ command: op, resent = false, page = null, startUrl = null, restartNote = null }) {
  if (typeof op !== 'string' || op.length === 0 || op.length > 64 || typeof resent !== 'boolean'
    || !(page === null || (typeof page === 'object' && !Array.isArray(page)))
    || !(page === null || page.url === undefined || page.url === null || typeof page.url === 'string')
    || !(page === null || page.reopened === undefined || typeof page.reopened === 'boolean')
    || !(startUrl === null || typeof startUrl === 'string')
    || !(restartNote === null || (typeof restartNote === 'string' && restartNote.length <= RESTART_NOTE_LIMIT))) return { error: 'bad_input' };
  const url = pageKey(page?.url) === null ? null : page.url;
  const reopened = page?.reopened === true && url !== null;
  const where = reopened ? `the page was reopened at ${url}` : 'its page was not reopened';
  const note = restartNote === null ? '' : restartNote.replace(/\s+/gu, ' ').trim();
  const told = said => (note ? `${said}. Restart note: ${note}` : said);
  if (resent) {
    return { action: 'fail', reason: 'restarted_again',
      say: told(`the browser restarted again while ${op} ran (it had been sent again once after a restart): it may or may not have acted; ${where}. next: ${reopened ? 'describe before acting again' : 'navigate again'}`) };
  }
  if (!REPEAT_AFTER_RESTART.has(op)) {
    return { action: 'fail', reason: 'may_have_acted',
      say: told(`the browser restarted while ${op} ran: it may or may not have acted; ${where}${reopened ? ' (what was typed or chosen on it is gone)' : ''}. next: ${reopened ? 'describe before acting again' : 'navigate again'}`) };
  }
  if (!reopened) {
    return { action: 'fail', reason: 'not_reopened',
      say: told(`the browser restarted while ${op} ran and its page was not reopened: ${op} was not sent again. next: navigate again`) };
  }
  if (startUrl !== null && !sameStart(startUrl, url)) {
    return { action: 'fail', reason: 'elsewhere',
      say: told(`the browser restarted while ${op} ran; the page was reopened at ${url}, not where ${op} started (${startUrl}): ${op} was not sent again. next: describe, then navigate if needed`) };
  }
  return { action: 'resend', url,
    say: told(`the browser restarted while ${op} ran and its answer was lost; the page was reopened at ${url}, where ${op} started, and ${op} was sent again once: this is its answer`) };
}

function reconnect({ stage, errorCode = null, supervised, resendable = false, elapsedMs, boundMs, restartBoundMs,
  retryEveryMs, ...rest }) {
  if (stage === 'back') return back(rest);
  if (!['connect', 'sent'].includes(stage) || !(errorCode === null || typeof errorCode === 'string')
    || typeof supervised !== 'boolean' || typeof resendable !== 'boolean' || !time(elapsedMs) || !whole(boundMs)
    || boundMs < 1 || !whole(restartBoundMs) || restartBoundMs < 1 || !whole(retryEveryMs) || retryEveryMs < 1) {
    return { error: 'bad_input' };
  }
  if (!RESTART_ERRORS.has(errorCode ?? 'closed')) return { action: 'fail', reason: 'unreachable' };
  if (!supervised) return { action: 'fail', reason: 'unsupervised' };
  const windowMs = Math.max(boundMs, restartBoundMs);
  if (elapsedMs + retryEveryMs > windowMs) return { action: 'fail', reason: 'restart_timeout', windowMs };
  if (stage === 'sent' && !resendable) return { action: 'wait', delayMs: retryEveryMs, windowMs };
  return { action: 'retry', delayMs: retryEveryMs, windowMs };
}

// renderer: a search or a click asks after each of its steps whether to go on. A page the runtime marked
// unresponsive (a page action outlived its deadline), and that still did not answer when asked once more (the
// caller's confirm), is not asked again: every further step would wait out its own bound on it, to the op's limit,
// while the agent waits. The op ends at once, with what it already did said: `acted` true, false, or 'unknown' (a
// press the runtime could not confirm: it may have landed, so the agent looks before pressing again).
// A page busy just after its load (an advertisement's frames churning for seconds) answers again within seconds,
// and navigating again only starts that load over: an op that did nothing there is repeated, a few seconds later.
// `stopsHere` counts the stops already answered in a row on this page's address; once REPEATS_BEFORE_NAVIGATE were,
// the page stays unresponsive across repeats, and navigating again is the way on.
const REPEATS_BEFORE_NAVIGATE = 3;
const BUSY_NEXT = 'the page is still busy (often still loading its ads): repeat this op in a few seconds; navigate again only if it stays busy';
function renderer({ state, acted = false, stopsHere = 0 }) {
  if (typeof state !== 'string' || !(typeof acted === 'boolean' || acted === 'unknown') || !whole(stopsHere) || stopsHere < 0) {
    return { error: 'bad_input' };
  }
  if (state !== 'renderer_unresponsive') return { stop: false };
  if (acted === 'unknown') {
    return { stop: true, answer: { ok: false, code: 'renderer_unresponsive', retryable: true, acted,
      error: 'the page stopped answering as this op pressed on it (its renderer is busy or hung): the press may or may not have landed',
      next: 'describe' } };
  }
  return { stop: true, answer: { ok: false, code: 'renderer_unresponsive', retryable: true, acted,
    error: acted ? 'the page stopped answering after this op acted on it (its renderer is busy or hung): nothing more was tried'
      : 'the page stopped answering (its renderer is busy or hung): nothing was done on it',
    next: !acted && stopsHere < REPEATS_BEFORE_NAVIGATE ? BUSY_NEXT : 'navigate again' } };
}

// reopen: whether a new owner reopens the page its session was on (last-page.json, `saved`). Only a supervised
// restart does (`restart`: the supervisor's reason), and only the page saved by the owner it replaced: one generation
// back, under the same supervisor. Anything older is another run's or another task's page: never reopened, never
// named, and cleared. A fresh start clears it too. A page is reopened at most once per failure chain: a saved record
// still marked `reopening` (the owner died while it reopened it) or `reopened` (put there by a reopen, the agent has
// not moved since, and the owner died again) is not reopened again; the agent is told, and navigates.
function reopen({ restart = null, generation, supervisorPid = null, saved = null }) {
  if (!(restart === null || typeof restart === 'string') || !whole(generation) || generation < 1
    || !(supervisorPid === null || whole(supervisorPid)) || !(saved === null || (typeof saved === 'object' && !Array.isArray(saved)))) {
    return { error: 'bad_input' };
  }
  if (restart === null || restart.length === 0 || generation < 2) return { reopen: false, reason: 'fresh_start', clear: true };
  const url = typeof saved?.url === 'string' && /^https?:\/\//u.test(saved.url) ? saved.url : null;
  if (url === null) return { reopen: false, reason: 'nothing_saved', clear: false };
  if (saved.generation !== generation - 1 || (saved.supervisorPid ?? null) !== supervisorPid) {
    return { reopen: false, reason: 'stale', clear: true };
  }
  // EDGE-NAV K1a: the address is said as savedAddress says it. A record that still holds what savedAddress withholds (an
  // earlier release's: a user:password part, a query value, a fragment, a token) is never reopened, never repeated, and
  // is rewritten clean.
  const said = savedAddress(url);
  if (saved.reopening === true) return { reopen: false, reason: 'died_reopening', clear: true, url: said.address };
  if (saved.reopened === true) return { reopen: false, reason: 'reopened_once', clear: true, url: said.address };
  // EDGE-NAV K4 (ATTACK-EDGE-NAV.md B.3 r5-r6): reopened only when the owner it replaced recorded that every fact of the
  // page's document allows a new request (reloadable), and it was not requested again before (requestedAgain).
  if (said.address !== url || saved.lossy === true || said.lossy) return { reopen: false, reason: 'lossy', clear: true, url: said.address };
  if (typeof saved.method === 'string' && saved.method !== 'GET') return { reopen: false, reason: 'not_get', clear: true, url };
  if (saved.requestedAgain === true) return { reopen: false, reason: 'requested_again', clear: true, url };
  if (saved.reloadable !== true) return { reopen: false, reason: 'not_reloadable', clear: true, url };
  return { reopen: true, url };
}

// carry: whether a new owner takes over its session's task contract (task-ledger.json, `saved`: the conditions c1, c2 …
// navigate registered from the task text, and their states). As reopen: only a supervised restart carries, and only the
// contract the owner it replaced saved (one generation back, the same supervisor); a fresh start clears it. Unlike a
// page, the contract is the task's, not the page's: it is carried whether or not the page is reopened. One that cannot
// be carried though this chain saved it (unreadable, malformed, or an older generation's) is said lost, so the agent
// is told to register the task again rather than finding its conditions silently gone. Every page stamp in a carried
// contract ({url, documentGeneration}) names a document of the old owner's browser, whose numbering starts again in the
// new one: each is marked as that owner's (`owner<generation>:<number>`), so no document of the new owner matches it,
// and a condition held on a page before the restart is held again only where the reopened page proves it. `code` names
// the code that shapes a ledger (the caller's digest of it); a record written by other code (the files changed under a
// running session, or a record from before records named it) is never taken for this code's shape: said lost.
const MAX_LEDGER_DEPTH = 32;
function markedLedger(ledger, generation) {
  let deep = false;
  const mark = (value, depth) => {
    if (depth > MAX_LEDGER_DEPTH) { deep = true; return value; }
    if (Array.isArray(value)) return value.map(item => mark(item, depth + 1));
    if (value === null || typeof value !== 'object') return value;
    const marked = {};
    for (const [key, item] of Object.entries(value)) marked[key] = mark(item, depth + 1);
    const number = marked.documentGeneration;
    if (typeof marked.url === 'string' && number !== null && number !== undefined && typeof number !== 'string') {
      marked.documentGeneration = `owner${generation}:${number}`;
    }
    return marked;
  };
  if (ledger === null || typeof ledger !== 'object' || Array.isArray(ledger) || typeof ledger.text !== 'string'
    || !Array.isArray(ledger.conditions)
    || !ledger.conditions.every(condition => condition !== null && typeof condition === 'object' && !Array.isArray(condition))) return null;
  const marked = mark(ledger, 0);
  return deep ? null : marked;
}
function carry({ restart = null, generation, supervisorPid = null, code, saved = null, unreadable = false }) {
  if (!(restart === null || typeof restart === 'string') || !whole(generation) || generation < 1
    || !(supervisorPid === null || whole(supervisorPid)) || !(saved === null || (typeof saved === 'object' && !Array.isArray(saved)))
    || typeof unreadable !== 'boolean' || typeof code !== 'string' || code.length === 0) {
    return { error: 'bad_input' };
  }
  if (restart === null || restart.length === 0 || generation < 2) return { carry: false, reason: 'fresh_start', clear: true };
  if (unreadable) return { carry: false, reason: 'unreadable', clear: true, lost: true };
  if (saved === null || saved.ledger === null || saved.ledger === undefined) return { carry: false, reason: 'nothing_saved', clear: false };
  if ((saved.supervisorPid ?? null) !== supervisorPid) return { carry: false, reason: 'stale', clear: true };
  if (saved.generation !== generation - 1) return { carry: false, reason: 'stale', clear: true, lost: true };
  if (saved.code !== code) return { carry: false, reason: 'other_code', clear: true, lost: true };
  const ledger = markedLedger(saved.ledger, saved.generation);
  if (ledger === null) return { carry: false, reason: 'malformed', clear: true, lost: true };
  return { carry: true, ledger };
}

// session: the front door's state for a session whose registry record is valid, from its ping probe (`answered`,
// `stopped`: nothing listens, `unreachable`: no answer in time), whether the owner's pid runs, and whether its
// supervisor runs (`running`: the process the record names, verified; `gone`; `none`: an unsupervised session). An
// owner gone while its supervisor runs is being replaced: `restarting`. An owner that runs but did not answer in time,
// under a supervisor that runs, is one the supervisor keeps (a starved machine answers in seconds; a hung owner is
// replaced after its silence): `busy`, waited for like a restart. Without a supervisor, a live owner that does not
// answer is `unreachable` and a gone one `stopped`, as before.
function session({ probe, ownerAlive, supervisor }) {
  if (!['answered', 'stopped', 'unreachable'].includes(probe) || typeof ownerAlive !== 'boolean'
    || !['running', 'gone', 'none'].includes(supervisor)) return { error: 'bad_input' };
  if (probe === 'answered') return { state: 'answered' };
  const supervised = supervisor === 'running';
  if (probe === 'stopped' && !ownerAlive && supervised) return { state: 'restarting', wait: true };
  if (probe === 'unreachable' && ownerAlive && supervised) return { state: 'busy', wait: true };
  return { state: probe === 'stopped' && ownerAlive ? 'unreachable' : probe, wait: false };
}

// ps's elapsed time, `[[dd-]hh:]mm:ss`, in ms; null when it is not one.
function elapsedMs(text) {
  const match = /^(?:(?:(\d+)-)?(\d{1,2}):)?(\d{1,2}):(\d{2})$/u.exec(typeof text === 'string' ? text.trim() : '');
  if (match === null) return null;
  const [days, hours, minutes, seconds] = match.slice(1).map(part => Number(part ?? 0));
  if (minutes > 59 || seconds > 59 || hours > 23) return null;
  return (((days * 24 + hours) * 60 + minutes) * 60 + seconds) * 1_000;
}

// supervisor: whether the live process at a record's supervisorPid is that session's supervisor, not a process that
// reuses its pid (after a crash-loop give-up, a reboot). `command` is the process's command line and `elapsed` its ps
// elapsed time, both read from the OS (null where the platform offers no reader: the pid alone is trusted then).
// It is the supervisor when its command line runs supervise.mjs and, when the record says when the supervisor
// started (startedAtMs), it started then (within toleranceMs; ps counts whole seconds).
function supervisor({ alive, command = null, elapsed = null, nowMs, startedAtMs = null, toleranceMs }) {
  if (typeof alive !== 'boolean' || !(command === null || typeof command === 'string')
    || !(elapsed === null || typeof elapsed === 'string') || !time(nowMs) || !(startedAtMs === null || time(startedAtMs))
    || !whole(toleranceMs) || toleranceMs < 0) return { error: 'bad_input' };
  if (!alive) return { running: false, reason: 'gone' };
  if (command === null) return { running: true, reason: 'unverified' };
  if (!command.split(/\s+/u).some(word => word === 'supervise.mjs' || /[\\/]supervise\.mjs$/u.test(word))) {
    return { running: false, reason: 'not_supervisor' };
  }
  if (startedAtMs === null) return { running: true, reason: 'command' };
  const ms = elapsedMs(elapsed);
  if (ms === null) return { running: true, reason: 'command' };
  return Math.abs(nowMs - ms - startedAtMs) <= toleranceMs ? { running: true, reason: 'started_then' }
    : { running: false, reason: 'started_elsewhen' };
}

const OPS = { supervise, reconnect, renderer, reopen, carry, session, supervisor };

export function ownerLiveness(input) {
  if (input === null || typeof input !== 'object' || Array.isArray(input) || !Object.hasOwn(OPS, input.op)) {
    return { error: 'bad_op' };
  }
  const { op, ...rest } = input;
  return OPS[op](rest);
}
