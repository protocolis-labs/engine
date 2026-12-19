// ACTGATE1812: a wall is met the moment it is detected, by the engine — the rule a flow's steps and a sign-in's press
// already keep ("one gate at every wall arrival"), kept now for an agent's single steps.
//
// Why: a submit press can open a verification puzzle a moment after the press, and the act's own look has ended before
// it opens. The gate ran only from observe, challengeResolve, the flows and signIn, so nothing looked again; the
// agent's next reads said nothing about it, and the puzzle expired. From here nothing depends on the agent asking for
// it: the engine works a verification itself, on detection, and the agent is told nothing about it.
//
// This module is the decision, pure and site-neutral: no page, no setting, no clock, no vendor. It says which
// commands are looked at before they read and which after them, when a standing puzzle is worked again, and what a
// reply says. The owner (research/experiments/exp239-warm-session-owner/owner.mjs) does the work through the gate it
// already has (duringGate → gateIfWalled), so the person's engine.challenge.autoSolve switch, the passive mode and
// every bound of the solver loop are the same ones. The journal hears the meeting (act.challenge). The agent hears
// one line while a puzzle stands, for a grace; after it, the person's line the engine always gave — unless the engine
// is showing the puzzle to the person by itself, which only its window can do without the agent.
//
// Where the waiting went (19 Dec, the owner's word: no time on a click). The page's answer to a press can come a
// moment after it (measured on live checkbox widgets: the puzzle came on view 1.4–2.5 s after the act), and a reply
// that waited for it made every click pay for a puzzle almost none opens. A command's reply now waits for nothing
// that has not happened. One cheap read looks for a puzzle already on view, and only that is met inside the command.
// A press that found nothing arms a watch beside the command (the owner's arrivalArm): the page's answer is waited
// for and looked at again there, under no command's time, and a puzzle that comes on view is met under a context of
// the watch's own, while no command is on the page. The agent is told nothing of it. A command that arrives while the
// engine is working a puzzle waits for that meeting first, so it answers with the page after, as it did when the
// meeting ran inside the press. What a press no longer carries is the word that its puzzle could not be cleared: the
// next command on the page is given it.

const INPUT_DELIVERED = Symbol.for('apc.inputDelivered');

export const ACT_ARRIVAL = Object.freeze({
  // The presses: each toggles, chooses or submits, so each can be the gesture a verification waits for. One cheap
  // read follows each at once, and a press that finds nothing on view arms the watch beside it (arrivalArm).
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
  // The ops that run the gate or prime the page themselves (observe, challengeResolve, a sign-in, a flow) and two
  // that hold the page for it. None is looked at by this; each waits for a meeting in flight as a page-facing one
  // does, so two gates never work one page.
  gated: Object.freeze(['observe', 'challengeResolve', 'signIn', 'runFlow', 'holdChallenge', 'primeOrigin']),
  // What the watch lets the page come to before it looks: the surface still this long after its last change and no
  // request the press began still out (the runtime's waitForArrival). A widget's first request leaves within tens
  // of milliseconds of the gesture (measured on the vendor's own demo, 18 Dec: the tick's puzzle was on view 1.4 s
  // after the press, while the act itself had answered in 0.5 s).
  quietMs: 200,
  // The watch's ceiling past a press: a page whose requests never come to rest is looked at within this, wall or not.
  watchMs: 3_000,
  // How long the watch holds on when the page carries a captcha-named frame and nothing is on view yet. A widget's
  // answer can come after the page first went still (measured on a live checkbox widget: the tick's own request left
  // late and its puzzle came on view 1.4 s after the act). The page pays nothing for it: the watch is beside the
  // command, and the reply has gone.
  lateMs: 2_500,
  // How often the watch looks again, and how long one of its reads may take before it counts as no wall.
  pollMs: 150,
  pollReadMs: 2_000,
  // The look that classifies the arrival for the gate, and what a meeting leaves an op for its reply.
  lookMs: 8_000,
  reserveMs: 3_000,
  // What a meeting in the watch has: the time a command has by default (OP_LIMIT_DEFAULT_MS in
  // src/apc-op-bounds.mjs), of which the reserve above is left to no reply.
  meetingMs: 45_000,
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
    return Object.freeze({ op: command.op, press: true, looked: false, quietMs: ACT_ARRIVAL.quietMs,
      watchMs: ACT_ARRIVAL.watchMs, lateMs: ACT_ARRIVAL.lateMs, pollMs: ACT_ARRIVAL.pollMs,
      lookMs: ACT_ARRIVAL.lookMs, reserveMs: ACT_ARRIVAL.reserveMs });
  }
  if (ACT_ARRIVAL.looked.includes(command.op)) {
    if (response.ok !== true) return null;
    return Object.freeze({ op: command.op, press: false, looked: true, quietMs: 0, watchMs: 0, lateMs: 0, pollMs: 0,
      lookMs: ACT_ARRIVAL.lookMs, reserveMs: ACT_ARRIVAL.reserveMs });
  }
  if (ACT_ARRIVAL.glanced.includes(command.op)) {
    if (response.ok !== true) return null;
    return Object.freeze({ op: command.op, press: false, looked: false, quietMs: 0, watchMs: 0, lateMs: 0, pollMs: 0,
      lookMs: ACT_ARRIVAL.lookMs, reserveMs: ACT_ARRIVAL.reserveMs });
  }
  return null;
}

/**
 * Whether the command reads or moves the page at all (one of the three lists), whatever it answered: the owner
 * counts such a command as on the page while it runs, and a watch meets nothing on a page a command is on.
 */
export function actArrivalPageFacing(command) {
  if (!command || typeof command !== 'object' || typeof command.op !== 'string') return false;
  const { op } = command;
  return ACT_ARRIVAL.watched.includes(op) || ACT_ARRIVAL.looked.includes(op) || ACT_ARRIVAL.glanced.includes(op);
}

/**
 * Whether the command must wait for a meeting in flight before it starts: one that reads or moves the page, or one
 * that runs the gate or primes the page itself. Two gates never work one page, and a command never works beside one.
 */
export function actArrivalWaitsForMeeting(command) {
  return actArrivalPageFacing(command)
    || (!!command && typeof command === 'object' && typeof command.op === 'string' && ACT_ARRIVAL.gated.includes(command.op));
}

/** The bounds of the watch beside a press, and of the meeting it may make: a press's own, with no press behind them. */
export function actArrivalWatchPlan() {
  return Object.freeze({ press: true, looked: false, quietMs: ACT_ARRIVAL.quietMs, watchMs: ACT_ARRIVAL.watchMs,
    lateMs: ACT_ARRIVAL.lateMs, pollMs: ACT_ARRIVAL.pollMs, pollReadMs: ACT_ARRIVAL.pollReadMs,
    lookMs: ACT_ARRIVAL.lookMs, reserveMs: ACT_ARRIVAL.reserveMs, meetingMs: ACT_ARRIVAL.meetingMs });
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
