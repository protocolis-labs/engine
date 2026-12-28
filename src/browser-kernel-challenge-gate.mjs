import { challengeShapeKey, challengeLessonFor, lessonClearingTool, challengeEvidenceEligible } from './pure/challenge-lessons.mjs';
// The challenge gate — what the engine does when a surface it arrived at is a
// bot wall. Protected machinery (STEALTH_AND_CHALLENGE_SUBSTRATE_DIRECTIVE.md):
// challenge patience with wall-dwell and re-entry, the unwitnessed-arrival
// courtesy re-navigation, the evidence-driven dispatcher and the second kernel.
// Every change here may only bound it, ground it in evidence, or make it more
// effective.
//
// It is one state machine behind explicit ports, so the loop that decides how
// long an agent waits at a wall is tested on a virtual clock with a fake
// browser, in milliseconds, instead of only against a live Chrome:
//   runtime  — the browser kernel the task runs on, as the gate uses it:
//              observe, a cheap isolated-world surface read, gate-owned
//              navigation, readiness, warm and dwell gestures (optionally
//              health). Kernel-agnostic: `kernel` names it ('chrome' today; a
//              Firefox runtime runs the same gate);
//   lane     — the other kernel: start one bounded read, get {promise, abort};
//              `kernel` names it;
//   profiles — wall profiles keyed (origin, kernel): load(origin, kernel),
//              store(origin, kernel, record); optionally the machine-wide
//              time-to-clear distribution, machineClearTimes(kernel) and
//              recordClear(kernel, ms);
//   cookies  — the durable save of the session's earned state;
//   clock    — now() (monotonic), wallNow() (epoch, for the runtime's
//              deadlines and the records), sleep(ms, {signal});
//   journal  — the owner's redacted journal.
//   CAPTCHASOLVER: an OPTIONAL pair, present only when the person's
//              engine.challenge.autoSolve setting armed the solver at
//              session build — `captchaSolving: true` plus
//              solveCaptcha({ observation, attempt, deadlineAtMs }) ->
//              { performed, method?, reason?, error? }, which runs one
//              discover/measure/capture/solve/input round through the
//              CHALLENGEVIEW20 runtime (never inside this module). The
//              loop below bounds its attempts and observes the site's
//              own verdict after every answer; `reason: 'unavailable'`
//              (local models not installed) ends the loop at once.
//   CAPTCHASOLVE1112 part 3: an OPTIONAL third, `challengeShowing() -> boolean`,
//              true when a verification region (an open puzzle) is on view. In
//              the captcha class the wall's own verification box is ticked
//              first, through the same actuator a bot_challenge wall uses,
//              inside the one solve window: the tick is the solver's input (an
//              unticked box is not a puzzle to answer). Not when a puzzle is
//              already showing (a click on the box would close or replace
//              it); a second tick only when the look after the first shows
//              nothing changed. Without the port nothing is assumed either way.
//
// Invariants, each with a unit test:
//   - ONE CLOCK. Every awaited step gets the smaller of its own bound and the
//     time left. The only step allowed past the deadline is the one
//     readiness-bounded observation that follows a re-entry, and a re-entry is
//     only started when that observation fits too.
//   - LOOK BEFORE ACTING, OBSERVE AFTER. The surface is observed immediately
//     before every re-entry (a wall that lifted is never reloaded away), and
//     once after it. The gate never returns an observation older than its last
//     navigation; it asserts so.
//   - ONE PREDICATE. "Walled" is isWalledState; "cleared" means the surface was
//     walled and no longer is. A captcha is never resolved by waiting and never
//     recorded as cleared; the person's solver setting is the one lane that may
//     clear one, and it clears through the same finish path as any other wall.
//   - EVIDENCE ONLY. A profile is written at a walled-to-cleared transition, on
//     a clean second-kernel read that was collected, or when the chain ran its
//     whole uncapped budget and the wall still stood. A proved clear remains
//     evidence under a cap; an incomplete/capped failure, captcha, hard block,
//     transport error or suspended interval never teaches stood.
//   - NO GLOBAL SWITCH. The per-flow caller cap is the only way to shorten the
//     earning loop, and a capped gate says the budget ran out rather than that
//     the wall resisted.
// Site-neutral: challenge classes and tool ids, never site or vendor names.
import {
  isWalledState, patienceBudgetFor, resolveChallengePlan,
} from './browser-kernel-challenge-tools.mjs';
import { SOLVER_POLICY } from './pure/challenge-solver.mjs';
import {
  buildWallProfile, kernelAdviceFor, WALL_PROFILE_KERNELS, wallHistoryFor,
} from './browser-kernel-wall-profile.mjs';

export const CHALLENGE_GATE_SCHEMA = 'apc-challenge-gate.v1';

export class BrowserKernelChallengeGateError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelChallengeGateError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelChallengeGateError(code, message);
}

// Timing constants, each with its reason. Nothing here is a wait: they are
// bounds and costs the loop plans against.
export const GATE_TIMING = Object.freeze({
  // A full observation's own bound, and the least it is given when the budget
  // is nearly spent (a shorter deadline only produces a refusal, not a look).
  observeBoundMs: 20_000,
  minObserveMs: 1_000,
  // A cycle is warm arrival, a staged dwell on the wall, the look, a re-entry
  // and the observation after it. Its minimum compressed cost is one dwell
  // stage (600 + 400 ms) plus the re-entry and its look; its planning cost is
  // the running mean of the cycles this gate measured, seeded with the measured
  // fixture cost of one warm-plus-two-stage cycle (6.2-8.9 s).
  minCycleMs: 2_500,
  cyclePriorMs: 6_000,
  // What a re-entry needs after the dwell: the navigation plus the
  // readiness-bounded observation that must follow it, all inside the budget.
  reentryReserveMs: 2_000,
  postReentryReadinessMs: 1_000,
  // The part of the reserve kept for the readiness wait and the look after the
  // navigation; the navigation itself gets the rest.
  postReentryLookMs: 900,
  // A wall's verification iframe needs a moment after the document loads
  // before its widget is genuinely interactive (measured: clicks inside the
  // first ~1.5 s race the frame's own listeners).
  widgetSettleMs: 1_500,
  // The second kernel is awaited for at most what is left plus this, then
  // aborted.
  laneGraceMs: 1_000,
  // The second kernel starts one poll in on a first visit: a wall that
  // self-clears in a few seconds should never spawn a second browser, and two
  // browser families from one address in a wall's first seconds is unmeasured.
  laneFirstVisitDelayMs: 3_000,
  // Wall-clock time that ran while monotonic time did not is a suspension.
  suspensionThresholdMs: 2_000,
  // The watcher: one cheap isolated-world read per tick; a full look on any
  // change of the wall's words or URL, and at most once a second on any other
  // change of text.
  tickMs: 250,
  textChangeLookEveryMs: 1_000,
  // Quiet: a wall that demands an action has gone idle after this long with no
  // exchange; one that announces its work has ended its automatic path after
  // this long of silence following an exchange.
  interactiveQuietMs: 2_000,
  passiveEndedQuietMs: 5_000,
  // A re-entry needs the wall's own exchange to have gone this silent.
  exchangeSilentMs: 2_000,
  // Pointer input on a wall that announces its work waits for its exchange to
  // go this quiet, or, with no exchange at all, this long after arrival.
  passiveInputQuietMs: 750,
  passiveFirstInputMs: 1_500,
  // What a root-first re-arrival adds to a re-entry: loading the origin root.
  rootHopMs: 1_500,
});

// CAPTCHASOLVE1112 part 3: what one tick needs inside the solve window: the actuator's own bound (the owner gives a widget
// activation ten seconds; the click itself is well under one) and the settle and look after it (1.5 s + 0.6 s).
const CAPTCHA_TICK_RESERVE_MS = 8_000;

const REQUIRED_PORTS = Object.freeze({
  runtime: ['observe', 'readSurface', 'navigate', 'waitForReadiness', 'warmArrival', 'dwellArrival'],
  lane: ['start'],
  profiles: ['load', 'store'],
  cookies: ['save'],
  clock: ['now', 'wallNow', 'sleep'],
});

function checkedPorts(ports) {
  if (!ports || typeof ports !== 'object') fail('challenge_gate_ports_invalid', 'the gate needs its ports');
  for (const [name, methods] of Object.entries(REQUIRED_PORTS)) {
    const port = ports[name];
    if (!port || typeof port !== 'object') fail('challenge_gate_ports_invalid', `the ${name} port is missing`);
    for (const method of methods) {
      if (typeof port[method] !== 'function') {
        fail('challenge_gate_ports_invalid', `the ${name} port has no ${method}()`);
      }
    }
  }
  if (typeof ports.journal !== 'function') fail('challenge_gate_ports_invalid', 'the journal port is missing');
  return ports;
}

// The gate ledger: what the engine met, what it RAN against it, what it
// deliberately did not run and why, and what it does not have at all. A
// toolbelt nobody can see the use of is indistinguishable from a toolbelt
// nobody used, so every lane writes here and the flow hands it back.
export function newGateLedger(nowMs = 0) {
  return {
    seen: false, challengeClass: null, resolved: null, via: null, kernel: null,
    // A surface that refuses outright ('block') or asks to be retried later
    // ('rate_limit') is not a challenge: nothing on it can be waited out.
    barrier: null, retryAfterMs: null,
    // Avoidance tools are properties of the engine, in force on every request
    // rather than invoked per wall: naming them as "run" would overclaim.
    toolsStanding: ['driver-hardening', 'session-state-persistence'],
    toolsRun: [], toolsSkipped: [], toolsUnavailable: [],
    classifiedInMs: null, classChangedAtMs: null, elapsedMs: null, verdictAtMs: null,
    lane: null, laneRanConcurrently: false, routedByProfile: false, routedByLesson: false,
    shape: null, lessonEncounters: 0, otherLessonEncounters: 0, dwellBudget: null,
    controls: [], startedAtMs: Math.round(nowMs), arrival: null, purpose: null,
    // How much earning loop this origin's history bought it, how long was
    // actually spent, and what ended the wait.
    patienceWindowMs: null, originHistory: null, originHistoryReason: null, originRecord: null,
    budgetSource: null, waitedMs: 0, stoppedBecause: null,
    budgetCappedByCaller: false, budgetCappedByFlow: false, cycles: 0, reentries: 0, suspendedMs: 0,
    profileWritten: null, preGateMs: null,
    // CAPTCHASOLVER: the engine's own solving of the captcha class. The
    // fields carry only the outcome (ran, attempts, solved/failed/
    // unavailable, method of the last attempt); the explanation words stay
    // class-neutral for the agent.
    solverRan: false, solverAttempts: 0, solverOutcome: null, solverMethod: null,
    // Which kernel the task runs on, and which kernel the evidence says this
    // origin accepts when that is a different one.
    kernelOfTask: null, recommendedKernel: null,
    // The page the wall was met on, as the gate first saw it.
    url: null,
  };
}

const SECONDS = ms => `${(Math.max(0, ms ?? 0) / 1_000).toFixed(1)}s`;

// Only closed status codes may cross from a failed read to the ledger.
const verificationTextFailures = new Map([
  ['verification_text_read_failed', 'APC could not read the text in the verification area.'],
  ['verification_text_empty', 'APC read the verification area and found no text.'],
  ['verification_text_unrecognized', 'APC found text in the verification area but could not identify what was requested.'],
]);

// The ledger in plain language, for the agent to relay to a person. Generated
// from the recorded facts rather than written alongside them, so the sentence
// and the fields can never disagree. It answers the questions someone actually
// has when a task pauses: what is in the way, what did the engine already try,
// why did it wait that long, why did it stop, and what happens next.
export function gateExplanation(gate) {
  if (gate.barrier === 'block') {
    return 'This site refused access outright. That is not a verification wall: there is nothing '
      + 'on the page to wait out or answer, so APC reported it at once instead of spending a budget on it.';
  }
  if (gate.barrier === 'rate_limit') {
    return `This site asked APC to slow down (too many requests)${gate.retryAfterMs !== null
      ? ` and to retry after ${SECONDS(gate.retryAfterMs)}` : ''}. That is not a verification wall, so APC `
      + 'reported it at once instead of waiting on it as one.';
  }
  // CAPTCHASOLVER: the engine handled (or tried to handle) the step itself.
  // These words are the agent-facing ones, so they stay class-neutral: an
  // agent learns that APC completed a verification step, never what to
  // call it. The person-facing setup hint names the tool; this does not.
  if (gate.solverRan) {
    if (gate.resolved === true) {
      return `This site put up a complex verification step; APC completed it itself in ${SECONDS(gate.elapsedMs ?? gate.waitedMs)} `
        + 'with its local models, and the clearance it issued has been saved, so later visits should arrive already cleared.';
    }
    // 0.10.5 local candidate, coherence M5: the fact only. The reply's one ask of the person is H7's line; the install
    // pointer lives on the person's own surfaces (the settings row), never beside it.
    if (gate.solverOutcome === 'unavailable') {
      return 'This site put up a complex verification step. APC\'s local solving models are not installed on this '
        + 'machine, so it could not work on the step itself.';
    }
    // Coherence M6 (H12's rule: the words follow the same verdict as the ledger): a browser lost during the solve keeps
    // the base's line; "did not pass" only once at least one answer was given (solverAnswers); no answer made says so.
    if (gate.stoppedBecause === 'kernel_lost') {
      return 'This site put up a complex verification step. The browser stopped answering while APC waited on the wall.';
    }
    if (!(gate.solverAnswers > 0)) {
      const failure = verificationTextFailures.get(gate.solverStopReason);
      if (failure) return `${failure} APC submitted no answer. Manual verification is needed.`;
      return 'This site put up a complex verification step. APC could not work on the step itself, so it stopped there.';
    }
    const attempts = gate.solverAttempts > 1 ? ` (${gate.solverAttempts} attempts)` : '';
    return `This site put up a complex verification step. APC worked on it itself${attempts} and did not pass, `
      + 'so it stopped there.';
  }
  const wall = gate.challengeClass === 'interactive_challenge'
    ? 'a bot-verification wall that asks the visitor to act, rather than one that clears itself'
    : gate.challengeClass === 'captcha' ? 'a captcha' : 'a bot-verification wall that usually clears itself';
  const lines = [`This site served ${wall}.`];
  const tried = [];
  if (gate.toolsRun.includes('challenge-patience')) tried.push('waited for it to lift');
  if (gate.toolsRun.includes('wall-dwell-reentry')) {
    tried.push(gate.reentries > 0
      ? `dwelt on the wall and re-entered ${gate.reentries === 1 ? 'once' : `${gate.reentries} times`} — the `
        + 'sequence that normally earns a clearance cookie, so later visits pass without a wall'
      : 'dwelt on the wall the way a patient visitor does');
  }
  if (gate.toolsRun.includes('alternate-kernel')) tried.push('retried through its second browser kernel');
  // The whole cost of handling the gate, counted from the wall's arrival: the
  // dwell and re-entry are real seconds too, and a number that omitted them
  // would under-report the wait to the person reading this.
  lines.push(`APC spent ${SECONDS(gate.elapsedMs ?? gate.waitedMs)} on it. Its hardened driver and any `
    + `clearance it already holds for this site are always in effect`
    + `${tried.length > 0 ? `; it also ${tried.join(', ')}` : ''}.`);
  if (gate.suspendedMs > 0) {
    lines.push(`The computer was asleep for ${SECONDS(gate.suspendedMs)} of that, so this attempt says `
      + 'nothing about the wall and nothing about it was recorded.');
  }
  if (gate.resolved === true) {
    lines.push(gate.via !== null && gate.via !== gate.kernelOfTask
      ? 'The second kernel read the page, but this browser is still walled, so the task cannot '
        + 'continue on this surface.'
      : 'The wall lifted and the clearance it issued has been saved, so later visits should arrive '
        + 'already cleared.');
    if (gate.originHistoryReason !== null && gate.originHistoryReason !== 'no_record') lines.push(historyLine(gate));
    return lines.join(' ');
  }
  lines.push({
    page_idle_awaiting_interaction: 'It stopped waiting because the page went idle: nothing further '
      + 'happens on this wall without an interaction, so more waiting would buy nothing.',
    window_exhausted: 'It stopped at the end of its budget with the wall still up.',
    escalated_to_captcha: 'The wall turned into a captcha while APC waited on it, and APC does not '
      + 'solve captchas, so it stopped there.',
    captcha_unsolved: 'APC does not solve captchas, so it reported this one at once instead of waiting on it.',
    kernel_lost: 'The browser stopped answering while APC waited on the wall.',
  }[gate.stoppedBecause] ?? 'The wall is still up.');
  if (gate.challengeClass !== 'captcha') {
    const activated = gate.toolsRun.filter(id => id === 'widget-activation' || id === 'sustained-gesture-hold');
    if (activated.length > 0) {
      lines.push(`APC performed the wall's verification widgets automatically (${activated.sort().join(', ')}).`);
    }
  }
  const hold = gate.toolsSkipped.find(entry => entry.id === 'sustained-gesture-hold');
  if (hold && /exposed to the caller/u.test(hold.reason)) {
    lines.push('This wall does carry a press-and-hold control, which the gate could not perform '
      + 'itself this run; it remains available in gate.controls.');
  }
  if (gate.challengeClass !== 'captcha') lines.push(historyLine(gate));
  if (gate.recommendedKernel !== null && gate.recommendedKernel !== undefined) {
    lines.push(`The record says this site stops this browser but has let the ${gate.recommendedKernel} `
      + 'kernel in, so the task could be routed there.');
  }
  return lines.join(' ');
}

// The origin's history as it is, and what it bought. A record that teaches
// nothing is said to, rather than passed off as a first visit.
function historyLine(gate) {
  if (gate.budgetCappedByCaller === true) {
    return 'The caller capped how long APC could spend here, so the wall was not given the full attempt '
      + 'it would otherwise get — this is a budget that ran out, not a wall that resisted everything.';
  }
  if (gate.budgetCappedByFlow === true) {
    return 'This task had already spent most of its time at walls, so this one was given what was left '
      + `(${SECONDS(gate.patienceWindowMs)}) — a budget that ran out, not a wall that resisted everything.`;
  }
  const record = gate.originRecord;
  const window = SECONDS(gate.patienceWindowMs);
  if (gate.originHistory === 'stood') {
    return `This site's wall has stood here ${record?.observations ?? 2} times, most recently `
      + `${ago(record?.ageMs)}; it kept the full first-visit budget (${window}).`;
  }
  if (gate.originHistory === 'cleared') {
    return `This site's wall has cleared here before; it kept the full first-visit budget (${window}).`;
  }
  const prefix = {
    stood_once: 'This site\'s wall stood here once before, which is not yet a pattern, so ',
    stood_aged_out: 'This site\'s wall stood here, but not recently, so ',
    cleared_aged_out: 'This site\'s wall cleared here, but not recently, so ',
  }[gate.originHistoryReason] ?? 'This was a first attempt at this site, so ';
  return gate.budgetSource === 'machine_clear_times'
    ? `${prefix}it was given ${window}: what walls on this machine usually take to clear, with a margin.`
    : `${prefix}it gets the full budget (${window}) because this is the visit that can earn the clearance.`;
}

const ago = ms => {
  if (!Number.isFinite(ms)) return 'recently';
  const minutes = Math.round(ms / 60_000);
  if (minutes < 60) return `${Math.max(1, minutes)} minute${minutes === 1 ? '' : 's'} ago`;
  const hours = Math.round(minutes / 60);
  if (hours < 48) return `${hours} hour${hours === 1 ? '' : 's'} ago`;
  return `${Math.round(hours / 24)} days ago`;
};

// Whether a second-kernel read actually got past the wall: it must have
// answered, with an ordinary status and a real amount of text, and the text
// must not be a wall by the shared vocabulary.
export function laneReadIsClean(read) {
  if (!read || typeof read !== 'object' || read.error) return false;
  if (Number.isSafeInteger(read.status) && read.status >= 400) return false;
  if (read.challengePresent === true) return false;
  return `${read.text ?? ''}`.replace(/\s+/gu, ' ').trim().length >= 64;
}

// A gesture told to stop returns within this (the runtime's contract).
const GESTURE_STOP_ALLOWANCE_MS = 150;

const gateRan = (gate, id) => {
  if (!gate.toolsRun.includes(id)) gate.toolsRun.push(id);
};
const gateSkipped = (gate, id, reason) => {
  if (!gate.toolsSkipped.some(entry => entry.id === id)) gate.toolsSkipped.push({ id, reason });
};
const holdControlRegistered = observation => (observation?.controls ?? [])
  .some(control => control.purpose === 'hold_challenge');
const widgetControlRegistered = observation => (observation?.controls ?? [])
  .some(control => control.purpose === 'widget_activation');
const originOf = url => { try { return new URL(url).origin; } catch { return null; } };
const isHttps = url => /^https:\/\//u.test(`${url ?? ''}`);

export function createChallengeGate(ports) {
  const { runtime, lane: lanePort, profiles, cookies, clock, journal } = checkedPorts(ports);
  // Passive: the gate only waits for a wall to lift on its own — no widget
  // performed, no pointer dwell, no re-entry, no second kernel. For an
  // operator whose rules forbid completing a verification challenge.
  const passive = ports.passive === true;
  // CAPTCHASOLVER: armed by the person's engine.challenge.autoSolve setting
  // at session build. solveCaptcha runs one bounded attempt (discover,
  // measure, capture, solve, input) outside this module; the loop here
  // bounds the attempts, settles, and observes the site's verdict after
  // every answer. Absent or off: the captcha path is exactly as before.
  // Passive mode never solves whatever the flag says — solving is a
  // gesture on the wall, exactly the thing an operator's passive rule
  // forbids.
  const captchaSolving = !passive && ports.captchaSolving === true && typeof ports.solveCaptcha === 'function';
  // The kernel the task runs on and the one the lane reads through. Nothing
  // below names a browser: results say which kernel resolved the wall, and a
  // task can continue only on its own.
  const taskKernel = typeof runtime.kernel === 'string' ? runtime.kernel : 'chrome';
  const laneKernel = typeof lanePort.kernel === 'string' ? lanePort.kernel : 'firefox';
  const viaTask = `${taskKernel}-kernel`;
  const viaLane = `${laneKernel}-kernel`;
  const now = () => clock.now();
  // The runtime's deadlines are epoch milliseconds; the gate plans on
  // monotonic time and converts at the port.
  // Whole epoch milliseconds: the runtime refuses any other deadline.
  const deadlineIn = ms => Math.round(clock.wallNow() + Math.max(1, ms));
  const sleep = (ms, signal) => clock.sleep(Math.max(1, ms), signal ? { signal } : {});
  const health = () => {
    try { return typeof runtime.health === 'function' ? runtime.health()?.state ?? 'healthy' : 'healthy'; }
    catch { return 'healthy'; }
  };
  const kernelLost = () => ['page_crashed', 'page_closed', 'context_closed', 'browser_disconnected']
    .includes(health());
  const loadProfile = (origin, kernel) => {
    if (origin === null) return null;
    try { return profiles.load(origin, kernel) ?? null; } catch { return null; }
  };
  const storeProfile = (origin, kernel, record) => {
    try { return profiles.store(origin, kernel, record); } catch { return null; }
  };
  const machineClearTimes = kernel => {
    try { return typeof profiles.machineClearTimes === 'function' ? profiles.machineClearTimes(kernel) ?? [] : []; }
    catch { return []; }
  };
  const surfaceNow = async boundMs => {
    try { return await runtime.readSurface({ deadlineAtMs: deadlineIn(boundMs) }); } catch { return null; }
  };

  // Origins whose root this session has already re-arrived through.
  const rootsTried = new Set();
  const rootOf = url => { try { return `${new URL(url).origin}/`; } catch { return null; } };

  // The one lane handle this gate object holds, keyed by URL, so a gate that
  // follows another on the same wall collects it instead of starting a second
  // read, and a flow that moves on aborts it instead of orphaning it.
  let heldLane = null;
  const abortLane = reason => {
    if (heldLane === null) return;
    heldLane.aborted = true;
    try { heldLane.handle.abort?.(reason); } catch { /* aborting is best-effort */ }
    heldLane = null;
  };

  // One observation, bounded by what is left (never less than the least that
  // produces a look). The unwitnessed-arrival courtesy stays: an observation
  // refused because the main document has no eligible witness gets exactly one
  // same-URL re-navigation per gate, which obtains a witnessed document.
  const observeBounded = async (context, { atLeastMs = GATE_TIMING.minObserveMs } = {}) => {
    const boundMs = Math.min(GATE_TIMING.observeBoundMs,
      Math.max(atLeastMs, context.deadlineAt === null ? GATE_TIMING.observeBoundMs : context.deadlineAt - now()));
    const startedAtMs = now();
    try {
      const observation = await runtime.observe({ deadlineAtMs: deadlineIn(boundMs),
        ...(context.widgetWithin ? { widgetWithin: context.widgetWithin } : {}) });
      return { observation, atMs: startedAtMs };
    } catch (error) {
      if (!context.renavigatedForWitness
        && String(error?.message ?? '').includes('no eligible independent response witness')) {
        context.renavigatedForWitness = true;
        const surface = await surfaceNow(2_000);
        if (/^https?:\/\//u.test(`${surface?.url ?? ''}`)) {
          await navigateOwned(context, surface.url);
          await readinessAfter(context, context.lastActionAtMs);
          const retriedAtMs = now();
          const observation = await runtime.observe({ deadlineAtMs: deadlineIn(boundMs),
            ...(context.widgetWithin ? { widgetWithin: context.widgetWithin } : {}) });
          return { observation, atMs: retriedAtMs };
        }
      }
      throw error;
    }
  };

  // A gate-owned navigation: the adapter passes challengeRecovery:false, since
  // the gate owns patience and re-entry. It loses the old 2 s floor: its
  // deadline is what is left (the caller only starts one that fits).
  const navigateOwned = async (context, url, { keepMs = 0 } = {}) => {
    const startedAtMs = now();
    context.lastActionAtMs = startedAtMs;
    const boundMs = context.deadlineAt === null ? 45_000
      : Math.max(250, Math.min(45_000, context.deadlineAt - now() - keepMs));
    try { await runtime.navigate({ url, deadlineAtMs: deadlineIn(boundMs) }); } catch { /* observed next */ }
    return startedAtMs;
  };
  const readinessAfter = async (context, anchorMs) => {
    // Bounded by its own ceiling and by what is left, keeping room for the
    // look that follows it.
    const ceilingMs = Math.round(Math.max(100, Math.min(GATE_TIMING.postReentryReadinessMs,
      context.deadlineAt === null ? GATE_TIMING.postReentryReadinessMs : context.deadlineAt - now() - 400)));
    try {
      await runtime.waitForReadiness({
        anchorAt: Math.round(clock.wallNow() - Math.max(0, now() - anchorMs)),
        quietMs: 400, domCeilingMs: Math.max(50, ceilingMs - 100),
        networkCeilingMs: Math.max(50, ceilingMs - 100),
        deadlineAtMs: deadlineIn(ceilingMs),
        stopWhen: 'walled',
      });
    } catch { /* readiness is a bound, not a requirement */ }
  };

  // The gate. `observation` is what the caller just saw; `arrival` names what
  // caused it (the flow's entry, an action, a tail step, an observe op);
  // `purpose` is 'interact' (the task continues on this browser) or 'read'
  // (the caller needs the page's content, from either kernel).
  // `budgetCapMs` shortens the window; `capSource` says who asked: the caller
  // (its per-flow gateBudgetMs) or the flow's own ceiling across its walls.
  async function gateIfWalled(observation, {
    ledger = null, purpose = 'interact', budgetCapMs = null, capSource = 'caller', arrival = 'entry',
    observedAtMs = null, surface = null, arrivalEpochMs = null, widgetWithin = null, attemptFloorMs = null,
  } = {}) {
    const gate = ledger ?? newGateLedger(now());
    const context = {
      gate, purpose, arrival,
      observation, observedAtMs: observedAtMs ?? now(),
      lastActionAtMs: -Infinity, deadlineAt: null, renavigatedForWitness: false,
      startedAtMs: now(), wallStartedAtMs: clock.wallNow(),
      // CAPTCHASOLVE1112 (parts 3 and 4): the control a caller pressed (the sign-in's), as the runtime names it; it lets the
      // finder tell two boxes apart by container on every look of this gate. Null for a gate no press brought here.
      widgetWithin,
      // CAPTCHASOLVE1112 part 4 (row 4.8): a caller that will start a solve attempt only when a full one fits gives that
      // least here (the sign-in's meeting: one attempt budget and the look after it). The gate's own rows keep the base's least.
      attemptFloorMs: Number.isSafeInteger(attemptFloorMs) && attemptFloorMs > 0 ? attemptFloorMs : null,
    };
    // What the arrival cost before the gate saw it (navigation, warmth,
    // readiness), reported beside the gate's own arrival-to-verdict time.
    if (Number.isFinite(arrivalEpochMs)) gate.preGateMs = Math.max(0, Math.round(context.wallStartedAtMs - arrivalEpochMs));
    if (!isWalledState(observation?.state)) {
      // Not a challenge. It may still be a surface that refuses outright or
      // asks to be retried later: that is reported at once, never waited on.
      const barrier = await barrierOf(observation, surface);
      if (barrier !== null) {
        gate.seen = true;
        gate.barrier = barrier.kind;
        gate.retryAfterMs = barrier.retryAfterMs ?? null;
        gate.resolved = false;
        gate.stoppedBecause = barrier.kind === 'block' ? 'blocked' : 'rate_limited';
        gate.arrival = arrival; gate.purpose = purpose;
        gate.elapsedMs = 0; gate.verdictAtMs = 0;
        return { observation, gate, resolved: false, via: null, stoppedBecause: gate.stoppedBecause };
      }
      return { observation, gate, resolved: null, via: null, stoppedBecause: null };
    }
    try { profiles.beginGate?.(); } catch { /* optional learning lifecycle */ }
    try {
      return await runGate(context, { budgetCapMs, capSource });
    } finally {
      // Nothing this gate started may outlive it unless the caller collects it.
      if (context.dwell) context.dwell.controller.abort();
      try { profiles.endGate?.(); } catch { /* persistence cannot fail a gate */ }
    }
  }

  const barrierOf = async (observation, knownSurface) => {
    if (!['unknown', 'automation_blocked'].includes(observation?.state)) return null;
    const surface = knownSurface ?? await surfaceNow(2_000);
    if (surface?.kind === 'block') return { kind: 'block' };
    if (typeof runtime.documentStatus === 'function') {
      try {
        const status = await runtime.documentStatus({ deadlineAtMs: deadlineIn(1_000) });
        if (status?.status === 429 || (status?.status === 503 && Number.isFinite(status?.retryAfterMs))) {
          return { kind: 'rate_limit', retryAfterMs: Number.isFinite(status.retryAfterMs) ? status.retryAfterMs : null };
        }
      } catch { /* no status is no evidence */ }
    }
    return null;
  };

  async function runGate(context, { budgetCapMs, capSource = 'caller' }) {
    const { gate, purpose } = context;
    gate.seen = true;
    gate.arrival = context.arrival;
    gate.purpose = purpose;
    gate.kernelOfTask = viaTask;
    const surface = await surfaceNow(2_000);
    const url = `${surface?.url ?? ''}`;
    const origin = isHttps(url) ? originOf(url) : null;
    const firstPlan = resolveChallengePlan({
      state: context.observation.state, survivedScoredTools: false,
      holdControlRegistered: holdControlRegistered(context.observation),
      demand: surface?.demand === true, surfaceText: `${surface?.text ?? ''}`,
    });
    gate.challengeClass = firstPlan.challengeClass;
    gate.kernel = firstPlan.kernel;
    gate.toolsUnavailable = [...firstPlan.unavailable];
    gate.classifiedInMs = Math.round(now() - context.startedAtMs);
    gate.controls = controlsOf(context.observation);

    // A captcha has nothing the engine can wait out or answer: reported at
    // once, never resolved, never recorded as cleared. The person's solver
    // setting is the one exception: armed, the bounded solve loop takes the
    // arrival from here (CAPTCHASOLVE1112 part 3: after the wall's own box is
    // ticked, once, when one is registered and no puzzle is showing).
    if (context.observation.state === 'captcha') {
      if (captchaSolving) return runCaptchaSolve(context, { budgetCapMs, capSource });
      return finish(context, { stoppedBecause: 'captcha_unsolved', surface });
    }

    // History supplies advice and evidence; every visit uses main's first-visit budget.
    // Shape evidence is fixed at classification, before any tools or outcomes.
    gate.shape = challengeShapeKey({ challengeClass: firstPlan.challengeClass,
      holdControlRegistered: holdControlRegistered(context.observation),
      widgetControlRegistered: widgetControlRegistered(context.observation), demand: surface?.demand === true });
    const records = Object.fromEntries(WALL_PROFILE_KERNELS.map(kernel => [kernel, loadProfile(origin, kernel)]));
    const own = records[taskKernel] ?? null;
    const wallNowMs = clock.wallNow();
    const { history, reason } = wallHistoryFor(own, wallNowMs);
    const lessonRecords = Object.fromEntries(WALL_PROFILE_KERNELS.map(kernel => {
      try { return [kernel, profiles.lessons?.(kernel) ?? null]; } catch { return [kernel, null]; }
    }));
    let lesson = { clearTimesMs: [], encounters: 0, otherEncounters: 0, readThrough: null, recommendedKernel: null };
    try { lesson = challengeLessonFor(lessonRecords, { shape: gate.shape, taskKernel, purpose, nowMs: Math.round(wallNowMs) }); }
    catch { /* invalid lessons never fail the gate */ }
    gate.lessonEncounters = lesson.encounters;
    gate.otherLessonEncounters = lesson.otherEncounters;
    const budget = patienceBudgetFor({ machineClearTimesMs: machineClearTimes(taskKernel) });
    gate.originHistory = history;
    gate.originHistoryReason = reason;
    gate.budgetSource = budget.source;
    if (own !== null) {
      const samples = [...(own.clearTimesMs ?? [])].sort((left, right) => left - right);
      gate.originRecord = { outcome: own.outcome, observations: own.observations,
        ageMs: Math.max(0, Math.round(wallNowMs - own.observedAtMs)),
        p95ClearMs: samples.length > 0 ? samples[Math.max(0, Math.ceil(samples.length * 0.95) - 1)] : null };
    }
    let windowMs = budget.patienceWindowMs;
    if (Number.isSafeInteger(budgetCapMs) && budgetCapMs >= 0 && budgetCapMs < windowMs) {
      windowMs = budgetCapMs;
      if (capSource === 'flow') gate.budgetCappedByFlow = true;
      else gate.budgetCappedByCaller = true;
    }
    gate.patienceWindowMs = windowMs;
    context.deadlineAt = context.startedAtMs + windowMs;
    context.cycleBudget = budget.dwellBudget;
    gate.dwellBudget = budget.dwellBudget;
    context.origin = origin;
    context.url = url;
    context.firstSurface = surface;
    gate.url = url || null;
    // The other kernel's record advises a READ only: a task that must continue
    // in this browser never gives up its own window because the other kernel
    // once read the page. The evidence that the origin rejects this kernel and
    // accepts the other is reported, for an owner that can route a whole flow.
    const advice = kernelAdviceFor(records, { taskKernel, purpose, nowMs: wallNowMs });
    context.laneAdvised = advice.readThrough === laneKernel || lesson.readThrough === laneKernel;
    gate.recommendedKernel = advice.recommendedKernel ?? lesson.recommendedKernel;
    // Whether this origin's record changed what ran.
    gate.routedByProfile = history === 'stood' || advice.readThrough === laneKernel;
    gate.routedByLesson = lesson.readThrough === laneKernel
      || (advice.recommendedKernel === null && lesson.recommendedKernel !== null);

    // A lane already running for this exact URL (an earlier gate on the same
    // wall) is collected rather than duplicated; any other is aborted.
    if (heldLane !== null && heldLane.url !== url) abortLane('superseded');
    return runLoop(context);
  }

  const controlsOf = observation => (observation?.controls ?? []).slice(0, 16)
    .map(control => ({ purpose: control.purpose, role: control.role ?? null, action: control.action ?? null }));

  // THE WATCHER. The gate waits on events, not on timers: every tick it reads
  // the surface through the runtime's cheap isolated-world probe (0-2 ms, never
  // the page's main world), plus two pieces of exchange evidence — the
  // network journal / quiet time, and a cookie change (an exchange done by a
  // form POST or a cookie-setting GET never reaches the journal). A full
  // observation runs only when something changed: the URL, the wall's own
  // words disappearing, or (at most once a second) any other change of text.
  const watchTick = async context => {
    const surface = await surfaceNow(1_000);
    const watch = context.watch;
    const nowMs = now();
    watch.samples += 1;
    if (surface === null) {
      watch.unreadable += 1;
      watch.lastTextChangeAtMs = nowMs;
      return watch.unreadable >= 4 ? 'unreadable' : null;
    }
    watch.unreadable = 0;
    let changed = null;
    if (watch.url !== null && surface.url !== watch.url) changed = 'url_changed';
    else if (watch.walled === true && surface.walled === false) changed = 'lifted';
    else if (watch.digest !== null && surface.textDigest !== watch.digest) {
      watch.lastTextChangeAtMs = nowMs;
      if (nowMs - watch.lastLookAtMs >= GATE_TIMING.textChangeLookEveryMs) changed = 'text_changed';
    }
    watch.url = surface.url;
    watch.walled = surface.walled;
    watch.digest = surface.textDigest;
    watch.demand = surface.demand === true;
    await readExchange(context);
    return changed;
  };
  const readExchange = async context => {
    const watch = context.watch;
    const sinceEpochMs = Math.round(context.wallStartedAtMs + (watch.arrivalAtMs - context.startedAtMs));
    if (typeof runtime.networkActivity === 'function') {
      try {
        const activity = await runtime.networkActivity({ sinceMs: sinceEpochMs });
        if (activity?.exchangeSeen === true) watch.exchangeSeen = true;
        if (Number.isFinite(activity?.quietForMs)) {
          watch.lastActivityAtMs = Math.max(watch.arrivalAtMs, now() - activity.quietForMs);
        }
      } catch { /* no evidence is no evidence */ }
    }
    if (typeof runtime.cookieDigest === 'function') {
      try {
        const digest = await runtime.cookieDigest({ url: watch.url ?? context.url, deadlineAtMs: deadlineIn(500) });
        if (watch.cookieDigest !== null && digest !== watch.cookieDigest) {
          // A cookie changed: an exchange completed, whatever carried it.
          watch.exchangeSeen = true;
          watch.cookieChangedAtMs = now();
          watch.lastActivityAtMs = Math.max(watch.lastActivityAtMs ?? 0, now());
        }
        watch.cookieDigest = digest;
      } catch { /* no evidence is no evidence */ }
    }
  };
  const quietForMs = context => now() - (context.watch.lastActivityAtMs ?? context.watch.arrivalAtMs);
  // Quiet, as a synchronous read: the text did not change across two samples
  // and nothing was exchanged for the class's quiet time. A passive wall that
  // never ran an exchange is never called quiet — it clears on a timer, and it
  // keeps its budget.
  const quiescent = context => {
    const watch = context.watch;
    const textStable = now() - watch.lastTextChangeAtMs >= 2 * GATE_TIMING.tickMs && watch.samples >= 2;
    if (!textStable) return false;
    if (interactiveLike(context)) return quietForMs(context) >= GATE_TIMING.interactiveQuietMs;
    return watch.exchangeSeen && quietForMs(context) >= GATE_TIMING.passiveEndedQuietMs;
  };
  const interactiveLike = context => context.gate.challengeClass === 'interactive_challenge';
  // A new arrival (the first sight, or a re-entry) restarts the evidence. Its
  // cookie baseline is what the browser held when the arrival BEGAN (before
  // the wall's document loaded), so an exchange that set its cookie before the
  // gate's first look is still seen as one.
  const arrive = (context, surface = null, cookieBaseline = null) => {
    context.watch = {
      arrivalAtMs: now(), url: surface?.url ?? context.url, walled: surface?.walled ?? true,
      digest: surface?.textDigest ?? null, demand: surface?.demand === true,
      lastTextChangeAtMs: now(), lastLookAtMs: now(), samples: 0, unreadable: 0,
      exchangeSeen: false, lastActivityAtMs: null,
      cookieDigest: cookieBaseline ?? context.watch?.cookieDigest ?? null,
      cookieChangedAtMs: null,
    };
  };
  const cookieDigestNow = async url => {
    if (typeof runtime.cookieDigest !== 'function') return null;
    try { return await runtime.cookieDigest({ url, deadlineAtMs: deadlineIn(500) }); } catch { return null; }
  };
  const arrivalCookieBaseline = async url => {
    if (typeof runtime.arrivalCookieDigest !== 'function') return null;
    try { return await runtime.arrivalCookieDigest({ url }); } catch { return null; }
  };

  async function runLoop(context) {
    const { gate } = context;
    const remaining = () => context.deadlineAt - now();
    let meanCycleMs = GATE_TIMING.cyclePriorMs;
    const cycleCost = () => Math.max(GATE_TIMING.minCycleMs, meanCycleMs);
    const cycleAffordable = () => gate.cycles < context.cycleBudget && remaining() >= cycleCost();
    // When the second kernel starts, on evidence: at first sight only for a
    // READ on an origin whose record advises it or that stood repeatedly; one
    // poll in for a wall that demands an action (two browser families from one
    // address in a wall's first seconds is unmeasured); after the first cycle
    // fails for a wall that announces its work.
    const laneAtFirstSight = context.purpose === 'read' && (context.laneAdvised || gate.originHistory === 'stood');
    context.laneDueAt = laneAtFirstSight ? context.startedAtMs
      : interactiveLike(context) ? context.startedAtMs + GATE_TIMING.laneFirstVisitDelayMs : Infinity;
    const scoredLaneAfterFailure = () => {
      if (!Number.isFinite(context.laneDueAt)) {
        context.laneDueAt = Math.max(now(), context.startedAtMs + GATE_TIMING.laneFirstVisitDelayMs);
      }
    };

    arrive(context, context.firstSurface, await arrivalCookieBaseline(context.url));
    let dwell = null;
    let reentryWithheld = false;
    // The dwell is due at first sight for a wall that demands an action; a wall that
    // announces its own work first gets to finish its own exchange before any
    // pointer input — measured on a live wall, that exchange ends ~1.1-1.4 s
    // after arrival.
    const dwellDue = () => {
      if (passive || dwell !== null || reentryWithheld || !cycleAffordable()) return false;
      if (interactiveLike(context)) return true;
      const sinceArrival = now() - context.watch.arrivalAtMs;
      if (context.watch.exchangeSeen) return quietForMs(context) >= GATE_TIMING.passiveInputQuietMs;
      return sinceArrival >= GATE_TIMING.passiveFirstInputMs;
    };
    const startDwell = () => {
      gate.cycles += 1;
      gateRan(gate, 'wall-dwell-reentry');
      gateRan(gate, 'arrival-warmth');
      const task = { startedAtMs: now(), done: false, controller: new AbortController() };
      context.dwell = task;
      // Planned to end early enough that the loop can notice and still afford
      // the re-entry and its look: a gesture that overruns its own deadline is
      // cut at deadline + the stopping allowance, and the loop reacts at once.
      const until = context.deadlineAt - GATE_TIMING.reentryReserveMs - GESTURE_STOP_ALLOWANCE_MS
        - GATE_TIMING.tickMs;
      task.promise = dwellFor(context, task.controller, until)
        .finally(() => { task.done = true; task.endedAtMs = now(); });
      return task;
    };
    const look = async ({ atLeastMs = GATE_TIMING.minObserveMs } = {}) => {
      const seen = await observeBounded(context, { atLeastMs });
      context.observation = seen.observation;
      context.observedAtMs = seen.atMs;
      context.watch.lastLookAtMs = now();
      gate.controls = controlsOf(seen.observation);
      // The wording is re-read on every look: a wall that turns from
      // announcing work to demanding an action is reclassified when it does.
      if (seen.observation?.state === 'bot_challenge') {
        const plan = resolveChallengePlan({ state: 'bot_challenge', demand: context.watch.demand,
          holdControlRegistered: holdControlRegistered(seen.observation) });
        if (plan.challengeClass === 'interactive_challenge' && gate.challengeClass !== plan.challengeClass) {
          gate.challengeClass = plan.challengeClass;
          gate.kernel = plan.kernel;
          gate.toolsUnavailable = [...plan.unavailable];
          gate.classChangedAtMs = Math.round(now() - context.startedAtMs);
          if (!Number.isFinite(context.laneDueAt)) {
            context.laneDueAt = Math.max(now(), context.startedAtMs + GATE_TIMING.laneFirstVisitDelayMs);
          }
        }
      }
      return seen.observation;
    };
    const walledStill = () => context.observation?.state === 'bot_challenge';
    const stopDwell = () => { if (dwell !== null && !dwell.done) dwell.controller.abort(); };

    // Widget actuators run AUTOMATICALLY (owner directive 2026-09-23): a
    // wall that carries a verification widget gets the widget performed —
    // checkbox first (cheap, common), then press-and-hold — without any
    // agent command. Bounded: one attempt per kind per gate run, charged
    // against the budget like a cycle, journal-annotated, re-observed
    // after. Dwell is stopped first: its pointer input belongs to scored
    // walls, and a widget wall clears on its own gesture.
    const actuated = new Map(); // purpose -> attempts
    const tryWidgetActuation = async () => {
      if (passive || typeof ports.actuate !== 'function') return false;
      // Patience before widgets (the directive's evidence order): a wall's
      // iframe is often still loading when the first observation registers
      // its checkbox — a click that early races the frame's own scripts.
      // The first widget attempt waits out the frame-settle bound unless
      // the wall demands action and patience is already exhausted.
      if (now() - context.startedAtMs < GATE_TIMING.widgetSettleMs
        && remaining() > GATE_TIMING.widgetSettleMs) return false;
      const order = ['widget_activation', 'hold_challenge'];
      for (const purpose of order) {
        if ((actuated.get(purpose) ?? 0) >= 2) continue;
        const present = purpose === 'widget_activation'
          ? widgetControlRegistered(context.observation)
          : holdControlRegistered(context.observation);
        if (!present) continue;
        const reserveMs = purpose === 'hold_challenge' ? 14_000 : 8_000;
        if (remaining() < reserveMs) continue;
        actuated.set(purpose, (actuated.get(purpose) ?? 0) + 1);
        stopDwell();
        const tool = purpose === 'widget_activation' ? 'widget-activation' : 'sustained-gesture-hold';
        gateRan(gate, tool);
        let outcome = { performed: false };
        try {
          outcome = await ports.actuate({ kind: purpose, observation: context.observation });
        } catch (error) {
          outcome = { performed: false, error: String(error?.message ?? error).slice(0, 120) };
        }
        journal('gate.actuate', { ok: outcome.performed === true, tool,
          kind: purpose, ...(outcome.error ? { error: outcome.error } : {}) });
        if (outcome.performed !== true) continue;
        // OBSERVE AFTER: the wall's verdict on the gesture.
        try { await look({ atLeastMs: 600 }); } catch { /* still walled */ }
        if (!walledStill()) return true;
      }
      return false;
    };

    for (;;) {
      if (kernelLost()) { stopDwell(); return finish(context, { stoppedBecause: 'kernel_lost' }); }
      if (!walledStill()) break;
      gateRan(gate, 'challenge-patience');
      if (await tryWidgetActuation()) break;
      maybeStartLane(context, context.laneDueAt);
      const settled = await collectLaneIfSettled(context);
      if (settled !== null) { stopDwell(); return settled; }
      if (remaining() <= 0) break;
      if (dwell === null && dwellDue()) dwell = startDwell();

      // The dwell finished and the wall still stands: re-enter, on evidence. A
      // decision deferred until the wall's exchange goes silent is taken up
      // again after the next tick, never in a spin.
      if (dwell !== null && dwell.done && dwell.pendingDecision !== true) {
        const cycleStartedAtMs = dwell.startedAtMs;
        dwell = null;
        context.dwell = null;
        // LOOK BEFORE ACTING: the surface as it is now, not as it was.
        const change = await watchTick(context);
        if (change === 'lifted' || change === 'url_changed' || context.watch.walled === false) {
          try { await look(); } catch { /* still walled, not quiet */ }
          if (!walledStill()) break;
        }
        const exchangeSettled = context.watch.exchangeSeen && quietForMs(context) >= GATE_TIMING.exchangeSilentMs;
        const evidence = interactiveLike(context) || exchangeSettled;
        if (!evidence && context.watch.exchangeSeen && remaining() >= GATE_TIMING.reentryReserveMs) {
          // Its exchange is still running: decide when it goes silent.
          dwell = { done: true, startedAtMs: cycleStartedAtMs, pendingDecision: true };
        } else if (!evidence) {
          reentryWithheld = true;
          gateSkipped(gate, 'wall-dwell-reentry', 'dwelt in place; re-entry withheld because a wall that '
            + 'announces its own work and has run no exchange restarts its countdown when reloaded');
          scoredLaneAfterFailure();
        } else if (remaining() < GATE_TIMING.reentryReserveMs) {
          gateSkipped(gate, 'wall-dwell-reentry', 'the re-entry and the look after it no longer fit the budget');
        } else {
          const reentryUrl = context.watch.url ?? context.url;
          if (/^https?:\/\//u.test(`${reentryUrl}`)) {
            // ROOT-FIRST RE-ARRIVAL: the runtime's own 403 root hop is off for
            // the gate's navigations; the gate owns it instead, as a registered
            // tool with evidence — a scored wall whose exchange ran and went
            // quiet — once per origin per session, paid from the deadline.
            const root = rootOf(reentryUrl);
            const origin = originOf(reentryUrl);
            if (gate.challengeClass === 'scored_challenge' && exchangeSettled && root !== null && root !== reentryUrl
              && !rootsTried.has(origin)
              && remaining() >= GATE_TIMING.reentryReserveMs + GATE_TIMING.rootHopMs) {
              rootsTried.add(origin);
              await navigateOwned(context, root, { keepMs: GATE_TIMING.reentryReserveMs });
              const atRoot = await surfaceNow(1_000);
              if (atRoot !== null && atRoot.walled === false) gateRan(gate, 'root-first-rearrival');
              else gateSkipped(gate, 'root-first-rearrival', 'the origin\'s root is walled too');
              journal('gate.root-rearrival', { ok: atRoot?.walled === false });
            }
            const cookiesBefore = await cookieDigestNow(reentryUrl);
            const navigatedAtMs = await navigateOwned(context, reentryUrl, { keepMs: GATE_TIMING.postReentryLookMs });
            gate.reentries += 1;
            journal('gate.reentry', { ok: true });
            // OBSERVE AFTER: one readiness-bounded observation, budgeted inside
            // the window; its evidence starts afresh at this arrival.
            await readinessAfter(context, navigatedAtMs);
            try {
              await look({ atLeastMs: 600 });
            } catch {
              context.observation = { state: 'bot_challenge', controls: [], unreadable: true };
              context.observedAtMs = now();
            }
            arrive(context, await surfaceNow(1_000), cookiesBefore);
            const cycleMs = now() - cycleStartedAtMs;
            meanCycleMs = gate.reentries === 1 ? cycleMs : (meanCycleMs * (gate.reentries - 1) + cycleMs) / gate.reentries;
            if (walledStill()) scoredLaneAfterFailure();
          }
        }
        continue;
      }

      // Nothing left to try and nothing moving: the wall waits for a person.
      if ((dwell === null || dwell.pendingDecision) && !cycleAffordable() && quiescent(context)) {
        stopDwell();
        return finish(context, { stoppedBecause: 'page_idle_awaiting_interaction' });
      }

      const waitMs = Math.min(GATE_TIMING.tickMs, remaining());
      if (waitMs <= 0) break;
      // A dwell that ends wakes the loop at once, not on the next tick.
      if (dwell !== null && !dwell.done && dwell.promise) {
        const tick = new AbortController();
        const onWake = () => tick.abort();
        wakeSignal(context).addEventListener('abort', onWake, { once: true });
        await Promise.race([sleep(waitMs, tick.signal), dwell.promise.catch(() => {})]);
        tick.abort();
        wakeSignal(context).removeEventListener('abort', onWake);
      } else {
        await sleep(waitMs, wakeSignal(context));
      }
      if (heldLane !== null && heldLane.settled) continue;
      if (dwell !== null && dwell.pendingDecision) {
        // A deferred re-entry decision: its exchange went silent, or never will
        // in time.
        if (quietForMs(context) >= GATE_TIMING.exchangeSilentMs || remaining() < GATE_TIMING.reentryReserveMs + 500) {
          dwell = { done: true, startedAtMs: dwell.startedAtMs };
        }
      }
      const change = await watchTick(context);
      if (change === null) continue;
      try { await look(); } catch { continue; }
      if (!walledStill()) { stopDwell(); break; }
      if (change === 'url_changed') arrive(context, await surfaceNow(1_000));
    }

    stopDwell();
    if (context.observation?.state === 'captcha') {
      // The wall hardened into the captcha class while the gate waited on
      // it. With the solver armed it is taken from here inside the wall's
      // own remaining budget (never a fresh window on top of the wait).
      if (captchaSolving) return runCaptchaSolve(context, { carryDeadline: true });
      return finish(context, { stoppedBecause: 'escalated_to_captcha' });
    }
    if (!isWalledState(context.observation?.state)) {
      return finish(context, { stoppedBecause: 'cleared' });
    }
    // The window closed on a wall that still stands: the last look is at most
    // one tick old, and is taken fresh if the watcher saw it change.
    return finish(context, { stoppedBecause: 'window_exhausted' });
  }

  // The signal that wakes a gate early: its lane landed. One per gate.
  function wakeSignal(context) {
    context.wake ??= new AbortController();
    if (heldLane !== null && heldLane.settled && (context.purpose === 'read' || context.laneAdvised)) {
      context.wake.abort();
    }
    return context.wake.signal;
  }

  // Warm arrival plus a staged dwell on the wall, bounded by `untilMs` and
  // abortable. It runs beside the watcher; the watcher aborts it the moment
  // the surface changes, and a read-purpose gate aborts it when its lane lands.
  // Best-effort by contract: a failed gesture never fails the gate.
  async function dwellFor(context, controller, untilMs) {
    wakeSignal(context).addEventListener('abort', () => controller.abort(), { once: true });
    // A gesture is awaited only until its own deadline (plus the runtime's
    // ~150 ms stopping allowance), or until aborted: one that keeps moving past
    // either cannot carry the gate over its budget.
    const bounded = async (work, boundMs) => {
      const timer = new AbortController();
      const onAbort = () => timer.abort();
      controller.signal.addEventListener('abort', onAbort, { once: true });
      try {
        await Promise.race([Promise.resolve(work).catch(() => {}),
          sleep(boundMs + GESTURE_STOP_ALLOWANCE_MS, timer.signal)]);
      } finally {
        controller.signal.removeEventListener('abort', onAbort);
        timer.abort();
      }
    };
    const warmMs = Math.min(12_000, Math.max(0, untilMs - now()) / 3);
    if (warmMs >= 250 && !controller.signal.aborted) {
      await bounded(runtime.warmArrival({ deadlineAtMs: deadlineIn(warmMs), signal: controller.signal }), warmMs);
    }
    const dwellMs = Math.min(20_000, untilMs - now());
    if (dwellMs >= 1_000 && !controller.signal.aborted) {
      await bounded(runtime.dwellArrival({ stages: 2, deadlineAtMs: deadlineIn(dwellMs), signal: controller.signal }),
        dwellMs);
    }
  }

  // Whether the lane can read this URL at all: the port says so when it knows
  // (a second kernel reads public https origins), else https is required.
  const laneServes = url => {
    try { return typeof lanePort.serves === 'function' ? lanePort.serves(url) === true : isHttps(url); }
    catch { return false; }
  };
  const maybeStartLane = (context, dueAt) => {
    if (passive || heldLane !== null || context.laneStarted === true) return;
    if (!laneServes(context.url)) {
      gateSkipped(context.gate, 'alternate-kernel', isHttps(context.url)
        ? 'the alternate-kernel lane reads public origins; this one is on this machine'
        : 'the alternate-kernel lane requires an https origin');
      return;
    }
    if (now() < dueAt || context.gate.challengeClass === 'captcha') return;
    const timeoutMs = Math.max(1_000, Math.round(context.deadlineAt - now()));
    let handle;
    try {
      handle = lanePort.start({ url: context.url, timeoutMs });
    } catch (error) {
      context.gate.lane = { error: String(error?.message ?? error).slice(0, 200) };
      return;
    }
    context.laneStarted = true;
    journal('challengeResolve.firefox-lane', { ok: true, concurrent: true });
    // The lane owns its original encounter, never a later collecting gate's
    // shape, cap, class or clocks. Only the shared writer flags are mutable.
    const laneStartedAtMs = now();
    const encounter = Object.freeze({ shape: context.gate.shape, origin: context.origin,
      challengeClass: context.gate.challengeClass, taskKernel, kernel: laneKernel, passive,
      capped: context.gate.budgetCappedByCaller || context.gate.budgetCappedByFlow,
      startedAtMs: laneStartedAtMs, wallStartedAtMs: context.wallStartedAtMs + (laneStartedAtMs - context.startedAtMs),
      gateStartedAtMs: context.startedAtMs, gateWallStartedAtMs: context.wallStartedAtMs });
    const held = { url: context.url, startedAtMs: encounter.startedAtMs, handle, encounter,
      settled: false, result: null, aborted: false, lessonWritten: false, profileWritten: false };
    held.promise = Promise.resolve(handle?.promise)
      .then(result => result ?? { error: 'the lane returned nothing' },
        error => ({ error: String(error?.message ?? error).slice(0, 200) }))
      .then(result => {
        held.clearMs = Math.max(0, Math.round(now() - encounter.startedAtMs));
        held.observedAtMs = Math.round(clock.wallNow());
        held.suspended = Math.max(
          (clock.wallNow() - encounter.wallStartedAtMs) - (now() - encounter.startedAtMs),
          (clock.wallNow() - encounter.gateWallStartedAtMs) - (now() - encounter.gateStartedAtMs)
        ) >= GATE_TIMING.suspensionThresholdMs;
        held.settled = true;
        held.result = result;
        writeLaneEvidence(held);
        // A gate that ends on this read (a read, or an advised origin) is woken.
        if (context.purpose === 'read' || context.laneAdvised) context.wake?.abort();
        return result;
      });
    heldLane = held;
    context.gate.laneRanConcurrently = true;
  };

  // A settled lane is judged the moment it is seen. A clean read ends a
  // read-purpose gate at lane time; for a task that must continue in this
  // browser it is attached to the ledger and Chrome keeps its budget.
  const collectLaneIfSettled = async context => {
    if (heldLane === null || !heldLane.settled) return null;
    const read = heldLane.result;
    writeLaneEvidence(heldLane);
    heldLane = null;
    return judgeLane(context, read);
  };
  const judgeLane = (context, read) => {
    const { gate } = context;
    gateRan(gate, 'alternate-kernel');
    const clean = laneReadIsClean(read);
    gate.lane = read?.error
      ? { error: read.error, collected: true, clean: false }
      : { collected: true, clean, status: read?.status ?? null, title: `${read?.title ?? ''}`.slice(0, 200),
        text: `${read?.text ?? ''}`.slice(0, 32_768) };
    journal('challengeResolve.outcome', { ok: true, resolved: clean });
    if (clean && (context.purpose === 'read' || context.laneAdvised)) {
      return finish(context, { stoppedBecause: 'lane_read', via: viaLane });
    }
    return null;
  };

  // The one exit. Settles the lane (collects it if it can still land inside
  // what is left plus a grace, else aborts it), writes the profile only where
  // there is evidence, and fills the ledger's honest totals.
  async function finish(context, { stoppedBecause, via = null }) {
    const { gate } = context;
    if (context.dwell) context.dwell.controller.abort();
    const cleared = stoppedBecause === 'cleared';
    if (cleared) {
      abortLane('the wall lifted on the Chrome kernel');
      gate.resolved = true;
      gate.via = viaTask;
      // A wall that just lifted set its clearance cookies THIS instant:
      // persist them durably before anything can lose them.
      await Promise.resolve(cookies.save({ durable: true })).catch(() => {});
    } else if (via === viaLane) {
      gate.resolved = true;
      gate.via = viaLane;
    } else {
      if (heldLane !== null && heldLane.settled) {
        const read = heldLane.result;
        writeLaneEvidence(heldLane);
        heldLane = null;
        const ended = judgeLane(context, read);
        if (ended !== null) return ended;
      } else if (heldLane !== null && stoppedBecause !== 'kernel_lost' && context.purpose === 'read') {
        // A caller that needs the page's content waits for the second kernel,
        // for at most what is left plus a grace, then aborts it.
        const waitMs = Math.max(0, context.deadlineAt === null ? 0 : context.deadlineAt - now())
          + GATE_TIMING.laneGraceMs;
        const controller = new AbortController();
        const read = await Promise.race([heldLane.promise, sleep(waitMs, controller.signal).then(() => null)]);
        controller.abort();
        if (read !== null) {
          writeLaneEvidence(heldLane);
          heldLane = null;
          const ended = judgeLane(context, read);
          if (ended !== null) return ended;
        } else {
          gate.lane = { pending: false, abandoned: true,
            reason: 'the second kernel did not answer inside the budget' };
          abortLane('the gate budget ran out');
        }
      } else if (heldLane !== null) {
        // A task that must continue in this browser cannot use the second
        // kernel's read, so it never waits for it: the lane finishes in the
        // background, its verdict is learned when it lands, and a later gate on
        // the same wall collects it.
        const held = heldLane;
        gate.lane = { pending: true, startedAtMs: Math.round(held.startedAtMs - context.startedAtMs) };
      }
      gate.resolved = false;
      gate.via = gate.via ?? viaTask;
    }
    gate.stoppedBecause = stoppedBecause;
    const suspendedMs = Math.max(0, (clock.wallNow() - context.wallStartedAtMs) - (now() - context.startedAtMs));
    if (suspendedMs >= GATE_TIMING.suspensionThresholdMs) gate.suspendedMs = Math.round(suspendedMs);
    gate.waitedMs = Math.round(now() - context.startedAtMs);
    gate.elapsedMs = gate.waitedMs;
    gate.verdictAtMs = gate.waitedMs;
    if (context.observation?.state === 'bot_challenge' || context.observation?.state === 'captcha') {
      const plan = resolveChallengePlan({
        state: context.observation.state,
        // Outcome evidence outranks vocabulary: a wall that survived the whole
        // scored chain behaves as the harder class, whatever its wording.
        survivedScoredTools: context.observation.state === 'bot_challenge'
          && gate.toolsRun.includes('challenge-patience') && !gate.budgetCappedByCaller && !gate.budgetCappedByFlow
          && gate.suspendedMs === 0 && ['window_exhausted', 'page_idle_awaiting_interaction'].includes(stoppedBecause),
        holdControlRegistered: holdControlRegistered(context.observation),
        demand: gate.challengeClass === 'interactive_challenge',
      });
      if (plan.applies && plan.challengeClass !== gate.challengeClass) {
        gate.challengeClass = plan.challengeClass;
        gate.kernel = plan.kernel;
        gate.toolsUnavailable = [...plan.unavailable];
        gate.classChangedAtMs = gate.waitedMs;
      }
      if (gate.challengeClass === 'interactive_challenge') {
        gateSkipped(gate, 'sustained-gesture-hold', holdControlRegistered(context.observation)
          ? 'a hold affordance is exposed to the caller, not performed automatically'
          : 'no unambiguous hold affordance on this surface');
      }
    }
    writeEvidence(context, stoppedBecause);
    assertFresh(context);
    // CHALLENGEVIEW20: opt-in observer only, after the complete gate's recorded outcome.
    if (!passive && gate.profileWritten === 'stood'
      && ['window_exhausted', 'page_idle_awaiting_interaction'].includes(stoppedBecause)) {
      try {
        if (ports.afterStood) journal('gate.person-ready', { ok: true, outcome: 'stood', stoppedBecause });
        const hint = await ports.afterStood?.(gate);
        if (hint) gate.personVerification = hint;
      } catch { /* person-view failure never changes the gate verdict */ }
    }
    return {
      observation: context.observation, gate, resolved: gate.resolved, via: gate.via,
      // The task can carry on only when the wall lifted on its own kernel: a
      // read through the other kernel is content, not a usable surface.
      continuable: gate.resolved === true && gate.via === viaTask,
      stoppedBecause, lane: gate.lane,
    };
  }

  // CAPTCHASOLVE1112 part 3: the tick pass of the captcha class, before the solve loop. At most two attempts, as on a
  // bot_challenge wall, and the second only when the look after the first shows nothing changed (A3: the box is still an
  // unticked candidate, and no challenge region is showing). Never begun while a challenge region is showing (T3a: the
  // puzzle is open; a click on the box would close or replace the one the solver is about to answer). The settle wait
  // before the first, as the actuator on a bot_challenge wall keeps: a wall's iframe is often still loading when the
  // observation registers its box. Each attempt needs room (the actuator's own bound and the look after it): without it
  // the pass is skipped, and said. Answers 'cleared' when the wall lifted on the tick; else false (the solver takes the
  // wall as it now stands).
  async function captchaWidgetPass(context, remaining) {
    const { gate } = context;
    const showing = async () => (typeof ports.challengeShowing === 'function'
      ? await Promise.resolve().then(() => ports.challengeShowing()).catch(() => false) === true : false);
    for (let attempt = 1; attempt <= 2; attempt += 1) {
      if (kernelLost() || !widgetControlRegistered(context.observation)) return false;
      if (await showing()) {
        if (attempt === 1) gateSkipped(gate, 'widget-activation', 'a challenge is already showing: the box is left alone, the solver takes the puzzle');
        return false;
      }
      // Room first, so a window too small for a tick leaves the solver exactly the time the base gave it.
      if (remaining() < CAPTCHA_TICK_RESERVE_MS) {
        gateSkipped(gate, 'widget-activation', attempt === 1
          ? 'the window has no room for the tick and the look after it'
          : 'the window has no room for a second tick and the look after it');
        return false;
      }
      if (attempt === 1) {
        const settleLeftMs = GATE_TIMING.widgetSettleMs - (now() - context.startedAtMs);
        if (settleLeftMs > 0 && remaining() > settleLeftMs) await sleep(settleLeftMs, wakeSignal(context)).catch(() => {});
        if (remaining() < CAPTCHA_TICK_RESERVE_MS) {
          gateSkipped(gate, 'widget-activation', 'the window has no room for the tick and the look after it');
          return false;
        }
      }
      gateRan(gate, 'widget-activation');
      let outcome = { performed: false };
      try {
        outcome = await ports.actuate({ kind: 'widget_activation', observation: context.observation });
      } catch (error) {
        outcome = { performed: false, error: String(error?.message ?? error).slice(0, 120) };
      }
      journal('gate.actuate', { ok: outcome.performed === true, tool: 'widget-activation',
        kind: 'widget_activation', ...(outcome.error ? { error: outcome.error } : {}) });
      if (outcome.performed !== true) return false;
      // OBSERVE AFTER: the wall's verdict on the gesture. The settle first: a challenge frame needs the same moment
      // before its next state is readable that a widget frame does.
      await sleep(GATE_TIMING.widgetSettleMs, wakeSignal(context)).catch(() => {});
      try {
        const seen = await observeBounded(context, { atLeastMs: 600 });
        context.observation = seen.observation;
        context.observedAtMs = seen.atMs;
        gate.controls = controlsOf(seen.observation);
      } catch { /* a refused look keeps the last observed state */ }
      if (!isWalledState(context.observation?.state)) return 'cleared';
    }
    return false;
  }

  // CAPTCHASOLVER: the bounded solve loop for the captcha class. One
  // arrival, at most SOLVER_POLICY.maxAttempts answers, each with its own
  // attempt budget inside the window; after every answer the site's own
  // verdict is observed (settle, look, judge) exactly as the widget
  // actuation path does. The loop is the reliability multiplier: the
  // measured per-session figures of this pipeline come from exactly this
  // bounded retry, not from per-answer accuracy. A dynamic challenge that
  // refreshes after a wrong answer is retried on its new content; a port
  // that cannot answer (`performed: false`) or reports its models missing
  // (`reason: 'unavailable'`) ends the loop at once — retrying a missing
  // capability buys nothing. The cleared path is the shared finish: the
  // clearance cookie is saved durably, the wall never learns it was
  // answered by machinery, and no profile or lesson is written for this
  // class.
  async function runCaptchaSolve(context, { budgetCapMs = null, capSource = 'caller', carryDeadline = false } = {}) {
    const { gate } = context;
    // Model warm-up is deliberately before the bounded attempt clock. A cold
    // grid model must never consume the solver's 18-second attempt budget.
    if (typeof ports.warmCaptchaModels === 'function') {
      await ports.warmCaptchaModels({ observation: context.observation }).catch(() => {});
    }
    // The solve window: the attempt budgets plus the settles and looks
    // between them. The escalated case keeps the wall's own deadline
    // (its wait already spent it); a first-sight arrival caps the window
    // to the caller's budget when that is the tighter bound.
    if (!carryDeadline) {
      let windowMs = SOLVER_POLICY.maxAttempts * SOLVER_POLICY.attemptBudgetMs
        + SOLVER_POLICY.maxAttempts * (GATE_TIMING.widgetSettleMs + GATE_TIMING.minObserveMs);
      if (Number.isSafeInteger(budgetCapMs) && budgetCapMs >= 0 && budgetCapMs < windowMs) {
        windowMs = budgetCapMs;
        if (capSource === 'flow') gate.budgetCappedByFlow = true;
        else gate.budgetCappedByCaller = true;
      }
      gate.patienceWindowMs = windowMs;
      context.deadlineAt = context.startedAtMs + windowMs;
    }
    const remaining = () => (context.deadlineAt === null ? Infinity : context.deadlineAt - now());
    // CAPTCHASOLVE1112 part 3 (D4, T3a, A3): the wall's own box is ticked first, inside this one window (no second window is
    // opened), through the actuator a bot_challenge wall already uses. An unticked box is the solver's input: with it left
    // alone the solver found no puzzle to answer (Saia: the solver alone, 204 ms, nothing answered). Cleared by the tick
    // alone: finished here, the solver not run. The ledger's order is the order of events: widget-activation, then solver.
    if (await captchaWidgetPass(context, remaining) === 'cleared') return finish(context, { stoppedBecause: 'cleared' });
    gateRan(gate, 'captcha-solver');
    gate.solverRan = true;
    // Coherence M6: answers actually performed, apart from tries (solverAttempts); set only when the solver runs, so an
    // unarmed ledger is unchanged.
    gate.solverAnswers = 0;
    for (let attempt = 1; attempt <= SOLVER_POLICY.maxAttempts; attempt += 1) {
      if (kernelLost()) return finish(context, { stoppedBecause: 'kernel_lost' });
      if (remaining() < Math.max(GATE_TIMING.minObserveMs, context.attemptFloorMs ?? 0)) break;
      const boundMs = Math.min(SOLVER_POLICY.attemptBudgetMs, remaining());
      let outcome = { performed: false };
      try {
        outcome = await ports.solveCaptcha({ observation: context.observation, attempt, deadlineAtMs: deadlineIn(boundMs) });
        if (!outcome || typeof outcome !== 'object') outcome = { performed: false, reason: 'bad_port' };
      } catch (error) {
        outcome = { performed: false, error: String(error?.message ?? error).slice(0, 120) };
      }
      gate.solverAttempts = attempt;
      if (outcome.method) gate.solverMethod = outcome.method;
      if (outcome.reason === 'unavailable') {
        gate.solverOutcome = 'unavailable';
        journal('gate.solve', { ok: false, attempt, reason: 'unavailable' });
        break;
      }
      const stopReason = outcome.performed !== true && verificationTextFailures.has(outcome.reason) ? outcome.reason : null;
      if (stopReason) gate.solverStopReason = stopReason;
      const error = stopReason ?? outcome.error;
      journal('gate.solve', { ok: outcome.performed === true, attempt,
        ...(outcome.method ? { method: outcome.method } : {}),
        ...(error ? { error } : {}) });
      if (outcome.performed !== true) { gate.solverOutcome = 'failed'; break; }
      gate.solverAnswers += 1;
      // OBSERVE AFTER: the site's verdict on the answer. The settle first:
      // a challenge frame needs the same moment before its next state is
      // readable that a widget frame does.
      await sleep(GATE_TIMING.widgetSettleMs, wakeSignal(context)).catch(() => {});
      try {
        const seen = await observeBounded(context, { atLeastMs: 600 });
        context.observation = seen.observation;
        context.observedAtMs = seen.atMs;
        gate.controls = controlsOf(seen.observation);
      } catch { /* a refused look keeps the last observed state */ }
      if (!isWalledState(context.observation?.state)) {
        gate.solverOutcome = 'solved';
        return finish(context, { stoppedBecause: 'cleared' });
      }
      // Still walled: the challenge refreshed after the answer, and the
      // next attempt takes it as it now stands.
      gate.solverOutcome = 'retrying';
    }
    if (gate.solverOutcome === null || gate.solverOutcome === 'retrying') gate.solverOutcome = 'failed';
    return finish(context, { stoppedBecause: 'captcha_unsolved' });
  }

  // Learning only from evidence (see the header). Each fact goes to the record
  // of the kernel it is about.
  function writeEvidence(context, stoppedBecause) {
    const { gate } = context;
    // Preserve main's evidence clock sample even when eligibility rejects a write.
    const observedAtMs = context.origin !== null && gate.suspendedMs === 0
      ? Math.round(clock.wallNow()) : Math.round(context.wallStartedAtMs + gate.waitedMs);
    const challengeClass = gate.challengeClass;
    if (!['scored_challenge', 'interactive_challenge'].includes(challengeClass)) return;
    const outcome = stoppedBecause === 'cleared' ? 'cleared' : 'stood';
    if (!challengeEvidenceEligible({ outcome, passive, suspended: gate.suspendedMs > 0,
      capped: gate.budgetCappedByCaller || gate.budgetCappedByFlow,
      error: context.observation?.unreadable === true || stoppedBecause === 'kernel_lost',
      hardBlock: context.observation?.state === 'automation_blocked',
      complete: ['window_exhausted', 'page_idle_awaiting_interaction'].includes(stoppedBecause)
        && gate.toolsRun.includes('challenge-patience') && context.observation?.state === 'bot_challenge' })) return;
    const clearMs = Math.round(gate.verdictAtMs ?? gate.waitedMs);
    const fields = outcome === 'cleared' ? { outcome, clearMs,
      clearedByTool: lessonClearingTool(gate.toolsRun) } : { outcome };
    if (!context.lessonWritten && gate.shape !== null) {
      context.lessonWritten = true;
      try { profiles.recordLesson?.(taskKernel, { shape: gate.shape, ...fields, observedAtMs }); }
      catch { /* learning never fails the gate */ }
    }
    if (context.origin === null || context.profileWritten) return;
    context.profileWritten = true;
    try {
      const record = buildWallProfile({ origin: context.origin, kernel: taskKernel, challengeClass, observedAtMs,
        ...fields, ...(outcome === 'cleared' ? { clearedByTool: gate.toolsRun.includes('wall-dwell-reentry')
          ? 'wall-dwell-reentry' : 'challenge-patience' } : {}) });
      storeProfile(context.origin, taskKernel, record);
      gate.profileWritten = record.outcome;
    } catch { /* learning never fails the gate */ }
    if (outcome === 'cleared') try { profiles.recordClear?.(taskKernel, clearMs); }
    catch { /* the distribution is best-effort */ }
  }

  // The ONLY lane evidence writer: settlement and collection share its flags.
  // Suspension was measured at settlement, before either persistent write.
  function writeLaneEvidence(held) {
    const { encounter: e, result: read } = held;
    if (!held.settled) return;
    const clean = laneReadIsClean(read);
    const outcome = clean ? 'cleared' : 'stood';
    if (!challengeEvidenceEligible({ outcome, passive: e.passive, capped: e.capped,
      suspended: held.suspended, error: held.aborted || Boolean(read?.error),
      hardBlock: read?.wallKind === 'block' || read?.settledBy === 'blocked',
      settledBy: read?.settledBy, complete: read?.challengePresent === true && read?.settledBy === 'walled_quiet' })) return;
    if (!['scored_challenge', 'interactive_challenge'].includes(e.challengeClass)) return;
    const fields = clean ? { outcome, clearMs: held.clearMs, clearedByTool: 'alternate-kernel' } : { outcome };
    if (!held.lessonWritten && e.shape !== null) {
      held.lessonWritten = true;
      try { profiles.recordLesson?.(e.kernel, { shape: e.shape, ...fields, observedAtMs: held.observedAtMs }); }
      catch { /* learning never fails the gate */ }
    }
    if (!held.profileWritten && e.origin !== null) {
      held.profileWritten = true;
      try { profiles.recordLaneProfile?.(e.origin, e.kernel, Object.freeze(buildWallProfile({ origin: e.origin, kernel: e.kernel,
        challengeClass: e.challengeClass, ...fields, observedAtMs: held.observedAtMs }))); }
      catch { /* learning never fails the gate */ }
    }
  }

  // The gate never returns an observation older than its last navigation.
  function assertFresh(context) {
    if (context.observedAtMs < context.lastActionAtMs) {
      fail('challenge_gate_stale_observation',
        'the gate would have returned an observation taken before its own last navigation');
    }
  }

  // Compatibility entry points, kept so every caller runs the same machine.
  // observeWithPatience: take the first observation here, then gate it.
  async function observeWithPatience(ledger = null, budgetCapMs = null, options = {}) {
    const context = { deadlineAt: null, renavigatedForWitness: false, lastActionAtMs: -Infinity, widgetWithin: options.widgetWithin ?? null };
    const first = await observeBounded(context, { atLeastMs: GATE_TIMING.observeBoundMs });
    const outcome = await gateIfWalled(first.observation, {
      ...options, ledger, budgetCapMs: budgetCapMs ?? options.budgetCapMs ?? null, observedAtMs: first.atMs,
    });
    return outcome.observation;
  }
  // A clearance a tool earned outside the gate (the caller's sustained-gesture
  // hold) is learned like one earned inside it.
  const externalEncounters = new Set();
  function learnClearance({ url, challengeClass = 'interactive_challenge', tool, clearMs = null,
    state, walled, hardBlock = false, error = false, verifiedUrl, surfaceKind, encounterId, startedAtMs, wallStartedAtMs } = {}) {
    if (typeof encounterId !== 'string' || !encounterId || externalEncounters.has(encounterId)) return null;
    externalEncounters.add(encounterId);
    const sampledAtMs = now(), wallAtMs = clock.wallNow();
    const suspended = !Number.isFinite(startedAtMs) || !Number.isFinite(wallStartedAtMs)
      || (wallAtMs - wallStartedAtMs) - (sampledAtMs - startedAtMs) >= GATE_TIMING.suspensionThresholdMs;
    const origin = isHttps(url) ? originOf(url) : null;
    if (origin === null || !['scored_challenge', 'interactive_challenge'].includes(challengeClass)
      || url !== verifiedUrl || surfaceKind === 'block' || surfaceKind === 'rate_limit'
      || !state || state === 'unknown' || walled !== false || isWalledState(state)
      || !challengeEvidenceEligible({ outcome: 'cleared', suspended, error: Boolean(error),
        hardBlock: hardBlock || state === 'automation_blocked' })) return null;
    try {
      const record = buildWallProfile({ origin, kernel: taskKernel, challengeClass, outcome: 'cleared',
        clearedByTool: tool, observedAtMs: Math.round(clock.wallNow()),
        ...(Number.isSafeInteger(clearMs) && clearMs >= 0 ? { clearMs } : {}) });
      storeProfile(origin, taskKernel, record);
      return record.outcome;
    } catch { return null; }
  }

  // resolveChallenge: the read-purpose gate on the current surface.
  async function resolveChallenge({ observation = null, gate = null, budgetCapMs = null } = {}) {
    let seen = observation;
    let observedAtMs = now();
    if (seen === null) {
      const context = { deadlineAt: null, renavigatedForWitness: false, lastActionAtMs: -Infinity };
      const first = await observeBounded(context, { atLeastMs: GATE_TIMING.observeBoundMs });
      seen = first.observation;
      observedAtMs = first.atMs;
    }
    const ledger = gate ?? newGateLedger(now());
    const outcome = await gateIfWalled(seen, { ledger, purpose: 'read', budgetCapMs, observedAtMs,
      arrival: 'resolve' });
    const plan = resolveChallengePlan({ state: outcome.observation.state,
      demand: ledger.challengeClass === 'interactive_challenge' });
    return {
      ok: true,
      resolved: outcome.resolved === true || (outcome.resolved === null && !isWalledState(outcome.observation.state)),
      via: outcome.via ?? viaTask, plan, state: outcome.observation.state,
      ...(ledger.lane ? { lane: ledger.lane } : {}),
      ...(ledger.lane?.error ? { laneError: ledger.lane.error } : {}),
      routedByProfile: ledger.routedByProfile,
      routedByLesson: ledger.routedByLesson,
      observation: outcome.observation,
    };
  }

  // Guard the complete public invocation, before its first clock/read/await.
  // The inner walled guard is nested; neither it nor a concurrent call can
  // release persistence while another public entry still owns awaited work.
  const gateEntry = operation => async (...args) => {
    try { profiles.beginGate?.(); } catch { /* optional learning lifecycle */ }
    try { return await operation(...args); }
    finally { try { profiles.endGate?.(); } catch { /* persistence cannot fail a gate */ } }
  };
  return Object.freeze({
    gateIfWalled: gateEntry(gateIfWalled),
    observeWithPatience: gateEntry(observeWithPatience),
    resolveChallenge: gateEntry(resolveChallenge),
    learnClearance,
    // A flow that moves on aborts a lane a previous flow left running, rather
    // than orphaning it.
    forgetLane() { abortLane('a new flow started'); },
    // A lane an earlier gate left running on `url`, collected if it lands
    // within `waitMs`: its read and whether it got past the wall, or null.
    collectHeldLane: gateEntry(async ({ url, waitMs = 0 }) => {
      if (heldLane === null || heldLane.url !== url) return null;
      const held = heldLane;
      if (!held.settled && waitMs > 0) {
        const controller = new AbortController();
        await Promise.race([held.promise, sleep(waitMs, controller.signal)]);
        controller.abort();
      }
      if (!held.settled) return { pending: true };
      if (heldLane === held) heldLane = null;
      return { read: held.result, clean: laneReadIsClean(held.result) };
    }),
    laneHeld: () => (heldLane === null ? null : { url: heldLane.url, settled: heldLane.settled }),
  });
}
