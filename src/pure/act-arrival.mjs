// ACTGATE1812: a wall is met the moment it is detected, by the engine, inside the op that detected it — the rule a
// flow's steps and a sign-in's press already keep ("one gate at every wall arrival"), kept now for an agent's single
// steps.
//
// Why: a submit press can open a verification puzzle a moment after the press, and the act's own look has ended before
// it opens. The gate ran only from observe, challengeResolve, the flows and signIn, so nothing looked again; the
// agent's next reads said nothing about it, and the puzzle expired. From here nothing depends on the agent asking for
// it: the engine works a verification itself, on detection, and the agent is told nothing about it.
//
// This module is the decision, pure and site-neutral: no page, no setting, no clock, no vendor. It says which
// commands wait for the page's answer and which only glance, when a standing puzzle is worked again, and what a
// reply says. The owner (research/experiments/exp239-warm-session-owner/owner.mjs) does the work through the gate it
// already has (duringGate → gateIfWalled), so the person's engine.challenge.autoSolve switch, the passive mode and
// every bound of the solver loop are the same ones. The journal hears the meeting (act.challenge). The agent hears
// one line while a puzzle stands, for a grace; after it, the person's line the engine always gave — unless the engine
// is showing the puzzle to the person by itself, which only its window can do without the agent.

const INPUT_DELIVERED = Symbol.for('apc.inputDelivered');

export const ACT_ARRIVAL = Object.freeze({
  // The presses: each toggles, chooses or submits, so each can be the gesture a verification waits for. Their
  // arrival is waited for (the runtime's waitForArrival): no request the act began still out, then the surface still.
  watched: Object.freeze(['clickPhrase', 'check', 'submit', 'press', 'search', 'refine', 'dispatch']),
  // The looks whose answer is the page as it stands: met before they read it, so the agent is given the page after
  // a puzzle, never the page while it stood.
  looked: Object.freeze(['read', 'describe']),
  // Every other op that reads or moves the page: one cheap read after it and no wait, so a puzzle that is already
  // open is met at once, wherever the engine next looks. Connection and session housekeeping (hello, status,
  // capability, settings, the broker's and the handoff's own ops) reads no page and is in neither list.
  glanced: Object.freeze(['navigate', 'back', 'forward', 'extract', 'scan', 'find', 'document',
    'readDocument', 'ariaRegion', 'readData', 'network', 'responses', 'screenshot', 'eval', 'localStorage',
    'embeddedState', 'dismissConsent', 'dismiss', 'hover', 'scroll', 'explore', 'waitFor', 'settle', 'advance',
    'fill', 'upload', 'download', 'drag', 'verify', 'finish']),
  // What the page's answer to a press must come to before the look: the surface still this long after its last change
  // and no request the press began still out (the runtime's waitForArrival), within watchMs whatever the page does.
  // A widget's first request leaves within tens of milliseconds of the gesture (measured on the vendor's own demo,
  // 18 Dec: the tick's puzzle was on view 1.4 s after the press, while the act itself had answered in 0.5 s — its own
  // settle ends before a widget's frames arrive), so a short quiet window still holds the look while one is out; on a
  // page that did nothing more the press answers about this much later and no more (measured 18 Dec, five presses
  // each: +0.4 s with a 400 ms window, +0.2 s with this one; a look pays nothing).
  quietMs: 200,
  // The watch's ceiling past a press: a page whose requests never come to rest answers within this, wall or not.
  watchMs: 3_000,
  // How long a press's watch holds on when the page carries a captcha-named frame and nothing is on view yet. A
  // widget's answer can come after the page first went still: measured on a live checkbox widget, the tick's own
  // request left late and its puzzle came on view 1.4 s after the act, the tick itself having answered in 0.5 s. A page
  // that carries no such frame pays nothing; one that carries one and opens nothing answers this much later.
  lateMs: 2_500,
  // How often the held watch looks again.
  pollMs: 150,
  // The look that classifies the arrival for the gate, and what a meeting leaves the op for its reply.
  lookMs: 8_000,
  reserveMs: 3_000,
});

// The one line an agent is given while something stands: no word of what it is, and nothing to call.
export const ACT_ARRIVAL_STANDBY = Object.freeze('Stand by: the engine is handling this page. Wait, then look again.');
// How long that line holds after a meeting that did not clear the puzzle. The engine reaches a person by itself only
// where the person's settings open a window without asking and window comes first (src/apc-challenge-view.mjs); with
// chat first, or a window that asks, the agent is the one who brings the puzzle to the person. Held forever, the quiet
// line would leave an unsolved puzzle standing with nobody told; held a moment, it costs one or two calm replies and
// then says what the engine has always said. Fifteen seconds is about two waits and two looks.
export const ACT_ARRIVAL_GRACE_MS = 15_000;

/**
 * Whether this command, as it answered, is looked at, and with what bounds. Null when it reads no page, when a
 * press delivered no input (a miss, a refusal before input), or when the reply is not an object.
 */
export function actArrivalPlan(command, response, { dispatched = 0 } = {}) {
  if (!command || typeof command !== 'object' || typeof command.op !== 'string') return null;
  if (!response || typeof response !== 'object' || Array.isArray(response)) return null;
  if (ACT_ARRIVAL.watched.includes(command.op)) {
    // Input reached the page: the kernel's own token on the reply, or the op's dispatch count. A tick the page did
    // not keep still delivered one (the checkbox flipped to its busy state), so `ok` is not the test.
    const delivered = response[INPUT_DELIVERED] === true || (Number.isSafeInteger(dispatched) && dispatched > 0);
    if (!delivered) return null;
    return Object.freeze({ op: command.op, waited: true, looked: false, quietMs: ACT_ARRIVAL.quietMs,
      watchMs: ACT_ARRIVAL.watchMs, lateMs: ACT_ARRIVAL.lateMs, pollMs: ACT_ARRIVAL.pollMs,
      lookMs: ACT_ARRIVAL.lookMs, reserveMs: ACT_ARRIVAL.reserveMs });
  }
  if (ACT_ARRIVAL.looked.includes(command.op)) {
    if (response.ok !== true) return null;
    return Object.freeze({ op: command.op, waited: false, looked: true, quietMs: 0, watchMs: 0, lateMs: 0, pollMs: 0,
      lookMs: ACT_ARRIVAL.lookMs, reserveMs: ACT_ARRIVAL.reserveMs });
  }
  if (ACT_ARRIVAL.glanced.includes(command.op)) {
    if (response.ok !== true) return null;
    return Object.freeze({ op: command.op, waited: false, looked: false, quietMs: 0, watchMs: 0, lateMs: 0, pollMs: 0,
      lookMs: ACT_ARRIVAL.lookMs, reserveMs: ACT_ARRIVAL.reserveMs });
  }
  return null;
}

/**
 * Whether a puzzle on view now was already worked on this document: one standing puzzle, one meeting. A puzzle the
 * engine met and could not clear is not met again by every look and press that follows (each would pay the window);
 * what those replies say is arrivalSaidNow's. It is met again when the document changes, or when the page clears it
 * and opens it anew (the stand is dropped at the first glance that sees nothing).
 */
export function arrivalStandHeld(stand, generation) {
  return stand !== null && Number.isSafeInteger(generation) && stand.generation === generation;
}

/**
 * What the reply says of a meeting. Cleared: nothing — the agent is given its own answer and never learns a
 * verification stood (the owner's word). Still standing: the one stand-by line, for now. The figures go to the journal.
 */
export function actArrivalMet(settled) {
  if (!settled || typeof settled !== 'object') return null;
  if (settled.resolved === true) return {};
  return { next: ACT_ARRIVAL_STANDBY };
}

/**
 * What a standing puzzle says on a look or a press that finds it already worked (one standing puzzle, one meeting):
 * `stand` is what its meeting left — when, the quiet line, and the person's line for after. While the engine is
 * showing the puzzle to the person by itself (`engineShows`), the quiet line holds for as long as the puzzle stands:
 * somebody is already on it. Otherwise it holds for the grace, and then the person's line is given, because nobody
 * else brings it to them. With no clock or no meeting time, the person's line is given.
 */
export function arrivalSaidNow(stand, { nowMs, engineShows = false, graceMs = ACT_ARRIVAL_GRACE_MS } = {}) {
  if (!stand || typeof stand !== 'object') return { next: ACT_ARRIVAL_STANDBY };
  const quiet = stand.quiet ?? { next: ACT_ARRIVAL_STANDBY };
  const honest = stand.honest ?? quiet;
  if (engineShows === true) return quiet;
  const elapsed = Number.isFinite(nowMs) && Number.isFinite(stand.atMs) ? nowMs - stand.atMs : null;
  return elapsed !== null && elapsed >= 0 && elapsed < graceMs ? quiet : honest;
}

/** Another wall's class (one the gate would dwell on): said on the act's reply as a fact, and left where it stands. */
export function actArrivalWall(kind) {
  return { wall: { walled: true, ...(kind === 'challenge' || kind === 'block' ? { kind } : {}) },
    next: 'The arrival is a verification wall: {"op":"observe"} classifies it and the engine works on it there.' };
}
