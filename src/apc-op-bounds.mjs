// One operation's time (2026-09-27): from the moment its line reaches the
// warm owner to its answer. Measured over 229 live runs, an op could wait on
// a hung advertisement frame until the owner's 360 s watchdog took the page,
// a killed client's op went on while the next queued behind it, and a page
// that never goes quiet paid a full settle wait two and three times in one
// op. Here: the limit each op runs under, the deadline every wait inside it
// takes its bound from, the phase it is in (for the journal), the signal that
// ends it early (its deadline passed, or its client gone), and the quick
// settle an op keeps to once a wait ended unsettled at its limit.
//
// Plain data and timers: no page, no browser, no socket.
import { AsyncLocalStorage } from 'node:async_hooks';

// Below an agent's shell timeout (commonly 120 s), and below the client's
// own default: an op answers before either gives up on it.
export const OP_LIMIT_DEFAULT_MS = 45_000;
export const OP_LIMIT_MIN_MS = 1_000;
export const OP_LIMIT_MAX_MS = 110_000;
// What a wait inside an op leaves of the op's time: its own answer, the
// journal, the reply.
export const OP_RESERVE_MS = 1_000;
// Less than this left to wait in, a step is not begun: its deadline would be
// a moment long (a callee refuses it as the caller's error, or takes the page
// for unresponsive), so the op ends there instead.
export const OP_MIN_WAIT_MS = 250;
// An op with less than this left when its turn comes is not begun.
export const OP_START_MIN_MS = 2_000;
// H15 (0.10.5): one rule for a wait inside an op (a wait for the page to draw,
// to settle, to answer). (1) A wait's own budget (refine's and search's 8 s)
// never cuts a page read's window: a read is cut only by the op's hard bound,
// the latest moment the work after it can begin, so a wait reads on the base's
// own cadence to the base's own end and begins no read the base would not;
// and the runtime's one bound never marks the page for missing a deadline
// under OP_MIN_WAIT_MS (browser-kernel-playwright-runtime.mjs #bounded). The
// base cut its wait's last read to the wait's end: a sliver read missed,
// marked the renderer unresponsive, and the op's next page step — the work
// the wait was for — refused with "a page action did not answer before its
// deadline" instead of answering. (A wait with its own floor, as submit's one
// optional read inside its 1.6 s, begins a read only with that floor left:
// src/pure/search-notice.mjs waitForDrawn's floorMs.)
// (2) A wait that comes BEFORE the op's own work ends with exactly what that
// work needs to be begun left beside the answer's reserve: its own floor,
// OP_MIN_WAIT_MS, below which the op's until refuses it
// (OP_BEFORE_WORK_RESERVE_MS, as an op's spare's `reserveMs`). That is the
// latest moment at which the base could still begin the same work, so the
// wait never ends earlier than the base's last chance; any more would lose an
// answer the base finds. A wait whose last timer runs late can still leave
// the work under its floor: the work the op then refuses to begin answers
// what the op already has (whenDataAnswers' first look, the read's first
// text), never the op's deadline. A wait after the work (a read of what an
// act drew) leaves the reserve only, as every step does.
export const OP_BEFORE_WORK_RESERVE_MS = OP_RESERVE_MS + OP_MIN_WAIT_MS;
// The window a wait gives one page read (search-drawn-step's READ_MS).
export const OP_READ_WINDOW_MS = 400;
// Once a settle wait ended unsettled at its limit, the op's later settle
// waits take at most this long (a page that never goes quiet will not go
// quiet a second time either).
export const QUICK_SETTLE_MS = 1_500;
// The client waits this long past an op's limit for its answer.
export const CLIENT_MARGIN_MS = 10_000;
// An op the owner puts no page-op limit on (a flow and a form's dispatch, the
// challenge gate's patience, an origin's priming dwell, an account's page or
// sign-in, a transfer a person approves, the Firefox lane) answers within the
// owner's watchdog, counted from its arrival, as every op's time is.
export const OWNER_WATCHDOG_MS = 360_000;
// Such an op not begun with this much of its watchdog's time left is not
// begun (answered op_deadline in its queue phase).
export const WATCHDOG_START_MIN_MS = 60_000;
// ...and its client waits past the watchdog: the owner answers first.
export const CLIENT_LONG_MS = OWNER_WATCHDOG_MS + CLIENT_MARGIN_MS;
//
// The classes, and who answers first (every bound counted from the moment the
// op's line reaches the owner, its wait in the queue included):
//
//   class                        owner answers by                client waits
//   page op (BOUNDED_OPS)        its limit: 45 s, or the wait     limit + 10 s
//                                asked for + 15 s (≤ 110 s)
//   any other queued op          the watchdog: 360 s              370 s
//   hello                        at once (never queued)           15 s
//
// A client that leaves ends its ops of every class: a page op at once (its
// waits and its input); any other at its next step (a flow between steps,
// observe before its gate — the gate's own waits run as they always have —,
// a Firefox read by its lane's abort). An op that cannot begin in time,
// whatever holds the page before it, is answered op_deadline in its queue
// phase when it no longer can: never later than its client's own bound.

// The ops an agent drives the Chrome page with, one after another: each is
// answered within its limit, whatever the page does.
export const BOUNDED_OPS = new Set(['navigate', 'read', 'describe', 'find', 'extract', 'document', 'clickPhrase', 'check',
  'fill', 'submit', 'press', 'back', 'forward', 'search', 'hover', 'explore', 'scroll', 'drag', 'waitFor', 'refine', 'screenshot', 'image',
  'settle', 'dismissConsent', 'eval', 'frameworkState', 'embeddedState', 'localStorage', 'readData', 'download', 'upload',
  'network', 'capability', 'advance', 'finish', 'dismiss', 'verify', 'taskReport', 'readDocument']);

const safe = value => Number.isSafeInteger(value) && value > 0;

// The limit ops run under by default: APC_OP_LIMIT_MS (1–110 s), else 45 s.
export function defaultOpLimitMs(env = process.env) {
  const asked = Number(env?.APC_OP_LIMIT_MS);
  return Number.isSafeInteger(asked) && asked >= OP_LIMIT_MIN_MS && asked <= OP_LIMIT_MAX_MS ? asked : OP_LIMIT_DEFAULT_MS;
}

// A wait the caller asked for by name (a waitFor's timeoutMs, a reply
// awaited, a download's, a list read over its pages), in the op or its view:
// the op's limit makes room for it.
function askedWaitMs(command) {
  const waits = [];
  if (command.op === 'waitFor') waits.push(safe(command.timeoutMs) ? Math.min(command.timeoutMs, 60_000) : 10_000);
  if (command.op === 'submit' && (command.awaitReply === true || safe(command.replyTimeoutMs))) {
    waits.push(Math.min(90_000, 15_000 + (safe(command.replyTimeoutMs) ? command.replyTimeoutMs : 30_000)));
  }
  if (command.op === 'clickPhrase' && command.download && typeof command.download === 'object') {
    waits.push(safe(command.download.timeoutMs) ? Math.min(command.download.timeoutMs, 120_000) : 30_000);
  }
  if (command.op === 'upload') waits.push(30_000);
  // PAIR29: the read that confirms an act waits for its words (default 10 s, at most 30 s).
  if (command.confirm && typeof command.confirm === 'object') {
    waits.push(safe(command.confirm.timeoutMs) ? Math.min(command.confirm.timeoutMs, 30_000) : 10_000);
  }
  const view = command.then;
  if (view && typeof view === 'object' && (typeof view.waitFor === 'string'
    || view.waitFor && typeof view.waitFor === 'object' && (view.waitFor.change === true || typeof view.waitFor.change === 'string'))) {
    waits.push(safe(view.timeoutMs) ? Math.min(view.timeoutMs, 60_000) : 10_000);
  }
  const pages = [command.pages, view?.pages, view?.extract?.pages].find(value => Number.isSafeInteger(value));
  if (pages > 1) waits.push(45_000);
  return waits.length === 0 ? null : Math.max(...waits);
}

// The limit one command runs under (ms), or null: an op with long bounds of
// its own, or one that never waits on the page, keeps the watchdog only — as
// does every op on an account's page (identityId: the account lane's own
// browser and bounds).
export function opLimitMs(command, { defaultMs = defaultOpLimitMs() } = {}) {
  if (!command || typeof command !== 'object' || !BOUNDED_OPS.has(command.op)) return null;
  if (command.identityId !== undefined) return null;
  // Finish's full lifetime includes its queue and preparation, not just
  // its body. The owner's race and every nested wait inherit this limit.
  if (command.op === 'finish') return Math.min(defaultMs, 40_000);
  const asked = askedWaitMs(command);
  return Math.min(OP_LIMIT_MAX_MS, Math.max(defaultMs, asked === null ? 0 : asked + 15_000));
}

// How long a client waits for one command's answer — the command as the
// owner runs it (prepareAgentCommand's): past a page op's limit by a margin
// (the owner answers op_deadline first, and stops the op when its client
// leaves); any other op, as long as clients always have.
export function clientTimeoutMs(command, { defaultMs = defaultOpLimitMs() } = {}) {
  const limit = opLimitMs(command, { defaultMs });
  return limit !== null ? limit + CLIENT_MARGIN_MS : CLIENT_LONG_MS;
}

// The ops that act on the page: an answer cut short says whether the act
// happened — yes, not yet (still looking for its control), or unconfirmed.
export const ACTING_OPS = new Set(['navigate', 'clickPhrase', 'check', 'fill', 'submit', 'press', 'back', 'forward',
  'search', 'hover', 'explore', 'scroll', 'drag', 'refine', 'upload', 'dismissConsent', 'advance', 'eval', 'finish', 'dismiss']);
// The phases in which an op has not yet delivered any input.
const BEFORE_INPUT = new Set(['queue', 'gesture', 'search']);

/**
 * The answer of a page op ended at its limit (`why` "op_deadline") or by its
 * client leaving ("client_gone"): where it was, the page's address, and — for
 * an op that acts — whether it acted: true (it said so), false (it had not
 * reached its input), else "unconfirmed". Never an act claimed.
 */
export function opEndAnswer({ op = null, why = 'op_deadline', phase = 'act', limitMs = null, acted = false, url = null } = {}) {
  const seconds = Math.round((limitMs ?? OWNER_WATCHDOG_MS) / 100) / 10;
  const didAct = !ACTING_OPS.has(op) ? undefined : acted === true ? true : BEFORE_INPUT.has(phase) ? false : 'unconfirmed';
  // Never begun: the ops before it held the page for all of its time.
  const queued = why !== 'client_gone' && phase === 'queue';
  return { ok: false, code: why === 'client_gone' ? 'client_gone' : 'op_deadline', phase,
    error: why === 'client_gone' ? 'the client left while the op ran: it was stopped'
      : queued ? `${op ?? 'the op'} could not begin within its ${seconds} s limit: an op before it still held the page (it was not begun)`
        : `${op ?? 'the op'} did not finish within its ${seconds} s limit (it was in its ${phase} phase): it was stopped`,
    ...(typeof url === 'string' && /^https?:/u.test(url) ? { page: { url } } : {}),
    ...(didAct !== undefined ? { acted: didAct } : {}),
    next: didAct === true || didAct === 'unconfirmed'
      ? 'look at the page (describe, read or find) before acting again: what the op did may stand'
      : queued ? 'try again once the page is free (ping says the queue\'s depth and how long it has been busy)'
        : 'look at the page (describe, read or find), then try again' };
}

// Thrown by a step an ended op would take: what follows it is not done.
export class OpEndedError extends Error {
  constructor(reason) {
    super(`the operation ended (${reason}) before this step`);
    this.name = 'OpEndedError';
    this.code = 'op_ended';
    this.reason = reason;
  }
}

// SCANCOST32 (FC-0275): where an op's `act` went, one level under its phases.
// A closed list: the journal's phases stay as they are (that set is closed and
// its readers add it up), this goes beside them under its own field. A name
// off this list counts as none. Journal only: never in a reply.
export const OP_SUB_PHASES = Object.freeze(['scan', 'list', 'read', 'target', 'bind', 'open', 'press', 'settle',
  'wait', 'hold', 'verify', 'draw', 'effect']);
const OP_SUB_PHASE_SET = new Set(OP_SUB_PHASES);

// SETTLEWHY (0.10.3): how each of an op's settle waits ended, for the journal
// only (never a reply, never a timing): which wait, the phase the op was in,
// how it ended, how long it waited, and the request types that held it.
// Closed lists only: a word off a list is dropped (a kind or a phase) or
// counted as `other` (an end, a request type); no address, no page word.
export const SETTLE_WAIT_LIMIT = 8;
// (`readiness`: a readiness wait no caller named — the runtime's own, a
// fill's, a navigate's landing; its phase says where.)
export const SETTLE_WAIT_KINDS = Object.freeze(['readiness', 'act-settle', 'view-again', 'pending', 'pending-draw',
  'data', 'data-draw', 'read-thin']);
export const SETTLE_WAIT_PHASES = Object.freeze(['queue', 'gesture', 'search', 'click', 'settle', 'view', 'navigate',
  'load', 'act', 'input']);
export const SETTLE_WAIT_ENDS = Object.freeze(['quiet', 'quiet:loading', 'ceiling:dom', 'ceiling:network',
  'ceiling:incomplete', 'ceiling:pending', 'deadline', 'aborted', 'walled', 'unresponsive', 'error',
  'none', 'gone', 'steady', 'pending', 'answered', 'no_time', 'other']);
// Request types as the browser names them (Playwright's resourceType) and the
// main-frame navigation readiness itself names.
export const SETTLE_HELD_TYPES = Object.freeze(['navigation', 'document', 'stylesheet', 'script', 'xhr', 'fetch',
  'prefetch', 'eventsource', 'websocket', 'manifest', 'texttrack', 'image', 'media', 'font', 'ping',
  'signedexchange', 'cspviolationreport', 'preflight', 'other']);
const SETTLE_WAIT_KIND_SET = new Set(SETTLE_WAIT_KINDS);
const SETTLE_WAIT_PHASE_SET = new Set(SETTLE_WAIT_PHASES);
const SETTLE_WAIT_END_SET = new Set(SETTLE_WAIT_ENDS);
const SETTLE_HELD_TYPE_SET = new Set(SETTLE_HELD_TYPES);
const settleWaitMs = value => (Number.isFinite(value) && value >= 0 ? Math.min(Math.round(value), 600_000) : null);

/**
 * One settle wait's journal record, or null (no known kind, no time): `kind`
 * from the closed list, `end` ("settled" is `quiet`), `ms`, and, when known,
 * `phase`, `held` (request types, sorted, at most 8), `domMs` and `netMs`
 * (the time the DOM tier and the request tier held it) and `quietSeen` (the
 * DOM was seen quiet in the wait and something else kept it waiting), and
 * `pastDomQuietMs` (R6: how much of the wait came after the DOM had been quiet
 * its own window since the action; a wait that ended quiet only).
 */
export function settleWaitRecord({ kind, phase = null, end, ms, held = [], domMs = null, netMs = null, quietSeen = null,
  pastDomQuietMs = null } = {}) {
  if (!SETTLE_WAIT_KIND_SET.has(kind)) return null;
  const waited = settleWaitMs(ms);
  if (waited === null) return null;
  const said = end === 'settled' ? 'quiet' : end;
  const types = [...new Set((Array.isArray(held) ? held : []).map(type => (SETTLE_HELD_TYPE_SET.has(type) ? type : 'other')))]
    .sort().slice(0, 8);
  const dom = settleWaitMs(domMs), net = settleWaitMs(netMs), past = settleWaitMs(pastDomQuietMs);
  return {
    kind,
    ...(SETTLE_WAIT_PHASE_SET.has(phase) ? { phase } : {}),
    end: SETTLE_WAIT_END_SET.has(said) ? said : 'other',
    ms: waited,
    ...(types.length > 0 ? { held: types } : {}),
    ...(dom !== null ? { domMs: dom } : {}),
    ...(net !== null ? { netMs: net } : {}),
    ...(typeof quietSeen === 'boolean' ? { quietSeen } : {}),
    ...(past !== null ? { pastDomQuietMs: past } : {}),
  };
}

// R6 step 1 (0.10.4, journal only): each refine look after the first, and whether a
// rule "a look at a document unchanged since the last look began is that look" would
// have reused it (src/browser-page-facets.mjs lookReuseWhy: the first guard that
// failed, a closed word, or none), whether the fresh look in fact read the same
// (`same`: a reuse there would have been right), and the look's own read time. Never
// a reply field; nothing of it decides anything. Sites: the refine loop's look after
// a criterion (A1), holdStill's first look (A2), its stay-still looks (B), any other.
export const LOOK_REUSE_SITES = Object.freeze(['loopTop', 'holdFirst', 'hold', 'other']);
export const LOOK_REUSE_WHY = Object.freeze(['no_previous', 'unread', 'acted', 'cut', 'args', 'document', 'address',
  'no_stamp', 'no_change_record', 'changed', 'controls', 'animating', 'shadow']);
const LOOK_REUSE_SITE_SET = new Set(LOOK_REUSE_SITES);
const LOOK_REUSE_WHY_SET = new Set(LOOK_REUSE_WHY);

/**
 * The journal's `lookReuse` for one op, from its noted looks (`{ site, why, same,
 * ms }`), or null where it noted none: `looks`, `would` and `wouldMs` (looks a reuse
 * would have spared and their read time), `stale` (would have reused a look that
 * read differently: a guard's miss), `missed` (refused one that read the same), and
 * per site `[looks, would, wouldMs]`, per refusal reason its count.
 */
export function lookReuseRecord(looks) {
  if (!Array.isArray(looks) || looks.length === 0) return null;
  const out = { looks: 0, would: 0, wouldMs: 0, stale: 0, missed: 0, sites: {}, why: {} };
  for (const look of looks) {
    if (!look || typeof look !== 'object') continue;
    const site = LOOK_REUSE_SITE_SET.has(look.site) ? look.site : 'other';
    const would = look.why === null;
    if (!would && !LOOK_REUSE_WHY_SET.has(look.why)) continue;
    const ms = Number.isFinite(look.ms) && look.ms >= 0 ? Math.min(Math.round(look.ms), 600_000) : 0;
    out.looks += 1;
    const entry = out.sites[site] ?? [0, 0, 0];
    entry[0] += 1;
    if (would) {
      out.would += 1; out.wouldMs += ms; entry[1] += 1; entry[2] += ms;
      if (look.same === false) out.stale += 1;
    } else {
      out.why[look.why] = (out.why[look.why] ?? 0) + 1;
      if (look.same === true) out.missed += 1;
    }
    out.sites[site] = entry;
  }
  return out.looks > 0 ? out : null;
}

// R6 (0.10.4): where a runtime's readiness answer keeps its tiers: the time the
// DOM tier and the request tier held the wait (domMs, netMs), whether the DOM
// was seen quiet with the wait going on (quietSeen), and, for a wait that
// ended quiet, how much of it came after the DOM had been quiet its own window
// since the action (pastDomQuietMs: the network tail). One non-enumerable
// symbol: the answer's fields, its spread and its JSON are as they were.
export const READINESS_TIERS = Symbol.for('apc.readinessTiers');

/**
 * Every readiness wait a runtime answers, inside an op, noted on that op
 * (SETTLEWHY): the runtime's own (`this.waitForReadiness`, its describe's,
 * its refine's, its back's) and the owner's alike. The wait itself is the
 * runtime's, untouched: the same input (a caller's `waitKind` label is taken
 * off it first), the same answer, the same throw. The record is the answer's
 * own words: its reason, its time, the types that held it. Once per runtime.
 */
const SETTLE_RECORDED = Symbol.for('apc.settleWaitsRecorded');
export function recordSettleWaits(runtime, { op = currentOp } = {}) {
  if (!runtime || typeof runtime.waitForReadiness !== 'function' || runtime[SETTLE_RECORDED] === true) return runtime;
  const wait = runtime.waitForReadiness;
  try {
    Object.defineProperty(runtime, 'waitForReadiness', { configurable: true, writable: true, enumerable: false,
      value: async function waitForReadiness(input, ...more) {
        const labelled = input !== null && typeof input === 'object' && Object.hasOwn(input, 'waitKind');
        let asked = input;
        if (labelled) { const { waitKind: _kind, ...rest } = input; asked = rest; }
        const verdict = await wait.call(this, asked, ...more);
        try {
          const tiers = verdict?.[READINESS_TIERS] ?? null;
          op()?.noteWait?.({ kind: labelled && typeof input.waitKind === 'string' ? input.waitKind : 'readiness',
            end: verdict?.settled === true ? (verdict.loading === true ? 'quiet:loading' : 'quiet') : verdict?.reason,
            ms: verdict?.waitedMs, held: Array.isArray(verdict?.heldBy) ? verdict.heldBy : [],
            ...(tiers ? { domMs: tiers.domMs, netMs: tiers.netMs, quietSeen: tiers.quietSeen, pastDomQuietMs: tiers.pastDomQuietMs } : {}) });
        } catch { /* a record never fails the wait */ }
        return verdict;
      } });
    Object.defineProperty(runtime, SETTLE_RECORDED, { value: true });
  } catch { /* a runtime that takes no wrapper keeps its own */ }
  return runtime;
}

/**
 * The journal's field for an op's settle waits (`{ settleWaits }`, or `{}`):
 * each record made again from its own fields (so nothing off the closed lists
 * reaches the journal however it was built), at most SETTLE_WAIT_LIMIT, and
 * how many more there were.
 */
export function journalSettleWaits(value) {
  if (!value || typeof value !== 'object' || !Array.isArray(value.waits)) return {};
  const waits = value.waits.slice(0, SETTLE_WAIT_LIMIT).map(record => (record && typeof record === 'object'
    ? settleWaitRecord({ kind: record.kind, phase: record.phase, end: record.end, ms: record.ms, held: record.held,
      domMs: record.domMs, netMs: record.netMs, quietSeen: record.quietSeen, pastDomQuietMs: record.pastDomQuietMs }) : null)).filter(Boolean);
  if (waits.length === 0) return {};
  const more = Math.max(0, value.waits.length - SETTLE_WAIT_LIMIT)
    + (Number.isSafeInteger(value.more) && value.more > 0 ? Math.min(value.more, 10_000) : 0);
  return { settleWaits: { waits, ...(more > 0 ? { more } : {}) } };
}

/**
 * One op's context. `limitMs` null: no deadline (the watchdog's own). The
 * phase starts as `queue` (the wait behind earlier ops, from `arrivedAtMs`);
 * `enter(name)` closes the one it is in.
 */
export function createOpContext({ op = null, limitMs = null, arrivedAtMs = Date.now(), clock = Date.now } = {}) {
  const controller = new AbortController();
  let deadlineAtMs = Number.isFinite(limitMs) ? arrivedAtMs + limitMs : Infinity;
  let phase = 'queue';
  let phaseAt = arrivedAtMs;
  const spent = new Map();
  // (Sub-phases, as phases: entering one closes the one it was in. `null`:
  // none, what the op does between them.)
  let subPhase = null;
  let subAt = 0;
  const subSpent = new Map();
  const enterSub = (name, counted) => {
    const now = clock();
    if (subPhase !== null) subSpent.get(subPhase)[0] += Math.max(0, now - subAt);
    subPhase = name;
    subAt = now;
    if (name === null) return;
    const entry = subSpent.get(name) ?? [0, 0];
    if (counted) entry[1] += 1;
    subSpent.set(name, entry);
  };
  let quick = false;
  let acted = false;
  // SETTLEWHY: the op's settle waits (the first SETTLE_WAIT_LIMIT), and how
  // many more there were.
  const waits = [];
  let waitsMore = 0;
  // R6 step 1: the op's refine looks as lookReuseRecord counts them (the first 256).
  const looks = [];
  let listCuts = 0; // SORTREAD0104: refine looks whose results-list read was cut by its time bound
  // The latest deadline a step of the op was given: how long work the op
  // began may still run after the op ends.
  let latestUntil = arrivedAtMs;
  const bounded = Number.isFinite(limitMs);
  const context = {
    op,
    limitMs: Number.isFinite(limitMs) ? limitMs : null,
    arrivedAtMs,
    signal: controller.signal,
    get deadlineAtMs() { return deadlineAtMs; },
    get phase() { return phase; },
    get quick() { return quick; },
    get acted() { return acted; },
    get latestUntil() { return latestUntil; },
    get ended() { return controller.signal.aborted; },
    get reason() { return controller.signal.aborted ? controller.signal.reason : null; },
    // The latest moment the op may begin: a page op with its start minimum
    // left of its limit (half its limit, if that is less); any other op with
    // a minute of its watchdog's time left.
    get startByMs() {
      return bounded ? deadlineAtMs - Math.min(OP_START_MIN_MS, Math.floor(limitMs / 2))
        : arrivedAtMs + OWNER_WATCHDOG_MS - WATCHDOG_START_MIN_MS;
    },
    // The watchdog's bound on an op without a limit, from its arrival.
    get watchdogAtMs() { return arrivedAtMs + OWNER_WATCHDOG_MS; },
    // What is left of the op's time (Infinity without a limit).
    left() { return Math.max(0, deadlineAtMs - clock()); },
    // The deadline of a step of `ms` inside the op: never past the op's own,
    // less what the op keeps for its answer. An ended op begins no step, nor
    // one with less than OP_MIN_WAIT_MS left to it: OpEndedError (its reason,
    // or op_deadline).
    until(ms, { reserveMs = OP_RESERVE_MS } = {}) {
      if (controller.signal.aborted) throw new OpEndedError(controller.signal.reason);
      const now = clock();
      if (bounded && deadlineAtMs - reserveMs - now < OP_MIN_WAIT_MS) throw new OpEndedError('op_deadline');
      const until = Math.max(now + 1, Math.min(now + ms, deadlineAtMs - reserveMs));
      latestUntil = Math.max(latestUntil, until);
      return until;
    },
    // The same for a step the op can do without (a hint, a wait for the page
    // to settle): null instead of an error when it has no time for it.
    spare(ms, options) {
      try { return context.until(ms, options); } catch { return null; }
    },
    // Enters a phase; the function it returns goes back to the one it left
    // (a wait inside a view is the view's again after it).
    enter(name) {
      const was = phase;
      const now = clock();
      if (name !== phase) {
        spent.set(phase, (spent.get(phase) ?? 0) + Math.max(0, now - phaseAt));
        phase = name;
        phaseAt = now;
      }
      return () => context.enter(was);
    },
    // Where the time went, in whole milliseconds, the phase it is in counted
    // to now: only the phases it spent any in.
    phases() {
      const out = {};
      const now = clock();
      for (const [name, ms] of spent) out[name] = ms;
      out[phase] = (out[phase] ?? 0) + Math.max(0, now - phaseAt);
      for (const [name, ms] of Object.entries(out)) {
        if (Math.round(ms) <= 0) delete out[name];
        else out[name] = Math.round(ms);
      }
      return out;
    },
    // A sub-phase of the op's act; the function it returns goes back to the
    // one it left. Names off the closed list are not counted.
    sub(name) {
      const was = subPhase;
      enterSub(OP_SUB_PHASE_SET.has(name) ? name : null, true);
      return () => { enterSub(was, false); };
    },
    // `{ name: [ms, entries] }`, or null where none was entered.
    subPhases() {
      if (subSpent.size === 0) return null;
      const now = clock();
      const out = {};
      for (const [name, [ms, entries]] of subSpent) {
        out[name] = [Math.round(ms + (name === subPhase ? Math.max(0, now - subAt) : 0)), entries];
      }
      return out;
    },
    // A settle wait's bound: the quick one once a wait ended unsettled (a
    // page op's only: an op with long bounds of its own keeps its waits).
    settleMs(ms) { return quick && bounded ? Math.min(ms, QUICK_SETTLE_MS) : ms; },
    // A settle wait's verdict: one that ended unsettled at its limit (a
    // ceiling) makes every later one quick. A wait cut short for another
    // reason (the page stopped answering, the op ended) proves nothing.
    noteSettle(verdict) {
      if (verdict && verdict.settled === false && /^ceiling|^unsettled$|^deadline$/u.test(`${verdict.reason ?? 'unsettled'}`)) quick = true;
      return verdict;
    },
    // SETTLEWHY: one settle wait's record (settleWaitRecord's fields; the
    // phase is the op's own when none is given). Never throws, never changes
    // the op.
    noteWait(fields) {
      try {
        const record = settleWaitRecord({ phase, ...fields });
        if (record === null) return;
        if (waits.length < SETTLE_WAIT_LIMIT) waits.push(record);
        else waitsMore += 1;
      } catch { /* a record that cannot be made is not made */ }
    },
    // `{ waits: [...], more? }`, or null where the op waited none.
    settleWaits() {
      if (waits.length === 0) return null;
      return { waits: waits.map(record => ({ ...record, ...(record.held ? { held: [...record.held] } : {}) })),
        ...(waitsMore > 0 ? { more: waitsMore } : {}) };
    },
    // R6 step 1 (journal only): one refine look's would-reuse verdict. Never
    // throws, never changes the op.
    noteLook(fields) {
      try { if (looks.length < 256 && fields && typeof fields === 'object') looks.push({ site: fields.site, why: fields.why, same: fields.same, ms: fields.ms }); } catch { /* not noted */ }
    },
    // The journal's `lookReuse`, or null where no look was noted.
    lookReuse() {
      try {
        const record = lookReuseRecord(looks);
        // SORTREAD0104: the looks whose results-list read its own time bound cut short (no observation), where any was.
        return listCuts > 0 ? { ...(record ?? {}), listCut: listCuts } : record;
      } catch { return null; }
    },
    // SORTREAD0104 (journal only): a refine look's results-list read was cut by its time bound.
    noteListCut() { listCuts += 1; },
    // The op delivered input to the page (a click, a key, words typed).
    noteActed() { acted = true; },
    // A supervised act's one attempt shares this op's clock, deadline and
    // phase accounting, but can be stopped without ending the op. A timed-out
    // read must never resume into a late input beside a safe retry. Record
    // phase entry even when it took zero milliseconds; a duration-only trail
    // cannot prove that no input was entered.
    attempt() {
      const stopped = new AbortController();
      const signal = AbortSignal.any([controller.signal, stopped.signal]);
      const entered = [];
      const child = Object.create(context);
      Object.defineProperties(child, {
        signal: { value: signal },
        ended: { get: () => signal.aborted },
        reason: { get: () => signal.aborted ? signal.reason : null },
      });
      child.check = () => {
        context.check();
        if (signal.aborted) throw new OpEndedError(signal.reason);
      };
      child.until = (...args) => { child.check(); return context.until(...args); };
      child.spare = (...args) => { try { return child.until(...args); } catch { return null; } };
      child.enter = name => {
        entered.push(name);
        // The restore callback belongs to the parent: restoring the op's
        // outer `act` phase is not another input entry.
        return context.enter(name);
      };
      return { context: child, phases: () => [...entered], stop: () => stopped.abort('attempt_stopped') };
    },
    // Ends the op: its signal aborts and its deadline is now, so every wait
    // it would begin next is a moment long.
    end(reason = 'ended') {
      if (controller.signal.aborted) return;
      deadlineAtMs = Math.min(deadlineAtMs, clock());
      controller.abort(reason);
    },
    // A step an ended op would take is not taken.
    check() {
      if (controller.signal.aborted) throw new OpEndedError(controller.signal.reason);
    },
  };
  return context;
}

// The op the current call runs in (AsyncLocalStorage: it follows every await
// and timer the op begins, its inner ops too — a search's click, a view).
export const opStore = new AsyncLocalStorage();
export const currentOp = () => opStore.getStore() ?? null;

/**
 * The op's work raced against its end: its deadline, or `end()` (its client
 * gone). `{ done: true, value | error }` when the work answered first; else
 * `{ done: false, why }` — and `running`, the work itself, still going.
 * `endsOnAbort: false` keeps the race to the deadline alone (work that does
 * not stop when asked must not be left running beside the next op);
 * `deadlineAtMs` races another bound than the op's own (a watchdog's).
 */
export function raceOpEnd(context, work, { endsOnAbort = true, deadlineAtMs = context.deadlineAtMs,
  timer = setTimeout, clear = clearTimeout, clock = Date.now } = {}) {
  const running = Promise.resolve().then(work).then(value => ({ done: true, value }), error => ({ done: true, error }));
  let handle = null;
  let onAbort = null;
  const ended = new Promise(resolve => {
    if (Number.isFinite(deadlineAtMs)) {
      handle = timer(() => resolve({ done: false, why: 'op_deadline' }), Math.max(0, deadlineAtMs - clock()));
    }
    if (endsOnAbort) {
      onAbort = () => resolve({ done: false, why: context.reason ?? 'ended' });
      if (context.signal.aborted) onAbort();
      else context.signal.addEventListener('abort', onAbort, { once: true });
    }
  });
  return Promise.race([running, ended]).then(result => {
    if (handle !== null) clear(handle);
    if (onAbort !== null) context.signal.removeEventListener('abort', onAbort);
    return { ...result, running };
  });
}

/**
 * The replies one connection is owed, in the order its lines arrived. A reply
 * given at its turn goes at once (every one before it has gone by then); one
 * due before its turn (an op answered in its queue phase) goes as soon as
 * every reply before it has: replies never overtake one another.
 */
export function createReplyLine() {
  const line = [];
  const flush = () => {
    while (line.length > 0) {
      const head = line[0];
      if (head.answered) { line.shift(); continue; }
      if (head.held === null) return;
      const send = head.held;
      head.held = null;
      head.answered = true;
      line.shift();
      try { send(); } catch { /* one reply's failure never holds the rest */ }
    }
  };
  return {
    // A place in the line for a line that arrived.
    owe() {
      const slot = { answered: false, held: null };
      line.push(slot);
      return slot;
    },
    // Its reply went at its turn (or it needs none): the replies held behind
    // it go now.
    answered(slot) {
      slot.answered = true;
      flush();
    },
    // Its reply is due before its turn: sent now if every reply before it
    // has gone, else as soon as they have. False if it had its reply.
    early(slot, send) {
      if (slot.answered || slot.held !== null) return false;
      slot.held = send;
      flush();
      return true;
    },
    get owed() { return line.filter(slot => !slot.answered).length; },
  };
}
