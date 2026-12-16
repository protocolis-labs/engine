// The account browser's challenge solving: the session solver's round, on the account browser's narrowed ports.
//
// One solver, one port contract, two adapters. The session owner's gateSolveCaptchaPort (owner.mjs) runs one round on the session
// runtime's broad ports; accountSolveRound runs the SAME round (route, keyword, cell crops, clip-then-detection fallback, the slider
// piece rule, the same pure solverPlan and the same local models) on the ports src/apc-identity-challenge-ports.mjs issues for the
// account page. Two differences, both narrowing:
//  - the plan is never performed as coordinates: accountActionsFromPlan maps it into cell indexes, one slider fraction or the one
//    measured submit, or refuses it whole; the point route has no account form, so it goes to the person without a capture;
//  - a refusal returns its code only ({performed:false, error:<code>}): no message text, no URL, no page words.
// solveAccountWall is the bounded loop the identity kernel runs when a challenge still stands after its own patient wait: fresh ports
// per attempt, issued under a challenge verdict for exactly the page's origin, released after every attempt, and the site's own
// verdict read after every attempt. The solver's own technology (src/pure/challenge-solver.mjs, src/challenge-solver-models.mjs) is
// used unchanged.

import { solverRoute, instructionKeyword, clipPrompts, cellCrops, pieceYBand, solverPlan, SOLVER_POLICY } from './pure/challenge-solver.mjs';
import { solverModelStatus, classifyCells, detectObjects, templateMatchPiece } from './challenge-solver-models.mjs';
import { challengePolicy } from './pure/challenge-view.mjs';
import { createAccountChallengePorts, accountActionsFromPlan } from './apc-identity-challenge-ports.mjs';

const ROUND_FAILED = 'challenge_round_failed';
const CODE_SHAPE = /^[a-z][a-z0-9_]{0,63}$/u;
// A refusal's code, and nothing else from the error: a code that is not a plain identifier becomes the generic one.
const codeOf = error => (typeof error?.code === 'string' && CODE_SHAPE.test(error.code) ? error.code : ROUND_FAILED);
const refused = error => ({ performed: false, error: typeof error === 'string' ? error : codeOf(error) });

/**
 * The person's switch, read exactly as the session solver reads it (owner.mjs, CAPTCHASOLVER): on by default, only an explicit
 * autoSolve 'off' disarms; settings the shared policy rejects leave it off (conservative); passive gate mode never solves.
 */
export function accountSolverArmed(challengeSettings, env = process.env) {
  if (env?.APC_GATE_MODE === 'passive') return false;
  try { return challengePolicy(challengeSettings).autoSolve !== 'off'; } catch { return false; }
}

/** The real local models bound to the ENGINE stateRoot, in the shape accountSolveRound takes. */
export function solverModelsFor(stateRoot) {
  let memo = null;
  return Object.freeze({
    status: () => {
      if (memo === null) {
        try { memo = solverModelStatus({ stateRoot }); } catch { memo = { available: false, reason: 'status_error' }; }
      }
      return memo;
    },
    classifyCells: args => classifyCells({ ...args, stateRoot }),
    detectObjects: args => detectObjects({ ...args, stateRoot }),
    templateMatchPiece: args => templateMatchPiece({ ...args, stateRoot }),
  });
}

/**
 * ONE round on the narrowed ports. `models` is {status, classifyCells, detectObjects, templateMatchPiece} (solverModelsFor binds the
 * real ones). Answers {performed:true, method} when an input was made, {performed:false, reason|method} when the round had nothing
 * to do, and {performed:false, error:<code>} on any refusal.
 */
export async function accountSolveRound({ ports, models, deadlineAtMs } = {}) {
  let available = false;
  try { available = models?.status?.()?.available === true; } catch { available = false; }
  if (!available) return { performed: false, reason: 'unavailable' };
  const perform = async (region, plan) => {
    // The plan maps into the account forms over the region the ports measured, or is refused whole (no input at all).
    const actions = accountActionsFromPlan(plan, region);
    // The deadline is checked again immediately before input: a round whose evidence gathering overran must never click into a
    // gate that moved on.
    if (Number.isFinite(deadlineAtMs) && Date.now() >= deadlineAtMs) return refused('deadline');
    await ports.input(region, actions);
    return { performed: true, method: plan.method };
  };
  try {
    if (Number.isFinite(deadlineAtMs) && Date.now() >= deadlineAtMs) return refused('deadline');
    const discovered = await ports.discover();
    if (!discovered) return refused('no_region');
    const region = await ports.measure(discovered.id);
    if (!region) return refused('region_not_measurable');
    const route = solverRoute(region);
    const keyword = instructionKeyword(region.instructions ?? '');
    if (route.route === 'grid') {
      if (!Array.isArray(region.cells) || region.cells.length < 4) return { performed: false, method: route.reason };
      const image = await ports.capture(region);
      if (keyword !== null) {
        const clipCells = await models.classifyCells({ image,
          crops: cellCrops({ cells: region.cells, box: region.box }), prompts: clipPrompts(keyword) });
        const plan = solverPlan({ region, evidence: { clipCells } });
        if (plan.answered) return await perform(region, plan);
      }
      // Per-cell scores selected nothing (or no keyword): the whole-image detector may still see partial objects the per-cell
      // route scored poorly, the published fallback for exactly that case.
      if (keyword !== null) {
        const detections = await models.detectObjects({ image, queries: [keyword] });
        const plan = solverPlan({ region, evidence: { detections, imageToPage: { dx: region.box.x, dy: region.box.y } } });
        if (plan.answered) return await perform(region, plan);
      }
      return { performed: false, method: 'grid-evidence-missing' };
    }
    // The point route answers with a coordinate, which the account browser has no form for: the person takes it, nothing captured.
    if (route.route === 'point') return { performed: false, method: 'point-unsupported' };
    if (route.route === 'slider') {
      // The piece is a measured image surface a fraction of the background's size, discovered by geometry like every other control.
      const [background, ...others] = region.surfaces ?? [];
      if (!background) return refused('no_image_surface');
      const backgroundArea = background.width * background.height;
      const piece = others.find(surface => {
        const area = surface.width * surface.height;
        return area >= backgroundArea * 0.03 && area <= backgroundArea * 0.3;
      });
      if (!piece) return refused('no_piece_surface');
      const image = await ports.capture(region);
      const templateMatch = await models.templateMatchPiece({ image,
        pieceCrop: { x: piece.x - region.box.x, y: piece.y - region.box.y, width: piece.width, height: piece.height },
        searchBand: pieceYBand({ region, pieceBox: piece }) });
      const plan = solverPlan({ region, evidence: { templateMatch, pieceBox: piece } });
      return plan.answered ? await perform(region, plan) : { performed: false, method: plan.method };
    }
    return { performed: false, method: route.reason };
  } catch (error) {
    return refused(error);
  }
}

/**
 * The bounded wall loop. Each attempt: a fresh set of ports issued under a challenge verdict for exactly `origin` (createPorts gets
 * {page, view, verdict, journal}), one round, the ports released, then the site's own verdict read (stillWalled). Stops on a clear,
 * on the attempt bound, on the deadline (no attempt starts after it), when no ports are issued, or when the models are unavailable.
 * Answers {attempts, cleared}; the journal receives safe fields only (attempt number and the round's codes).
 */
export async function solveAccountWall({ page, view, origin, solveRound, stillWalled, journal = () => {},
  attempts = SOLVER_POLICY.maxAttempts, deadlineAtMs, createPorts = createAccountChallengePorts } = {}) {
  const note = entry => { try { journal(entry); } catch { /* the journal never fails a solve */ } };
  // The verdict the ports are issued under: a challenge for exactly this origin while the loop runs, absent once it has returned.
  let holding = typeof origin === 'string' && origin.length > 0;
  const verdict = () => (holding ? { state: 'challenge', origin } : null);
  const bound = Number.isSafeInteger(attempts) && attempts > 0 ? Math.min(attempts, SOLVER_POLICY.maxAttempts) : 0;
  let made = 0, cleared = false;
  try {
    while (holding && made < bound && !cleared) {
      if (!Number.isFinite(deadlineAtMs) || Date.now() >= deadlineAtMs) break;
      let ports = null;
      try { ports = createPorts({ page, view, verdict, journal: note }); } catch { ports = null; }
      if (!ports) break;
      made += 1;
      let outcome;
      try {
        outcome = await solveRound({ ports, deadlineAtMs });
      } catch (error) {
        outcome = refused(error);
      } finally {
        try { await ports.release(); } catch { /* release is best effort; the lease is the ports' own */ }
      }
      const safe = { op: 'attempt', attempt: made, performed: outcome?.performed === true };
      for (const key of ['method', 'reason', 'error']) {
        if (typeof outcome?.[key] === 'string' && /^[A-Za-z0-9_-]{1,64}$/u.test(outcome[key])) safe[key] = outcome[key];
      }
      note(safe);
      if (outcome?.reason === 'unavailable') break;
      let walled = true;
      try { walled = (await stillWalled()) !== false; } catch { walled = true; }
      if (!walled) cleared = true;
    }
  } finally {
    holding = false;
  }
  note({ op: 'done', attempts: made, cleared });
  return { attempts: made, cleared };
}

/**
 * The person's switch as the session owner arms the session solver (owner.mjs): the settings are loaded on their own, and a load
 * that FAILS leaves the challenge settings absent, which the shared policy reads as on (routing seat ruling, 20 Nov 23:00Z: exactly as
 * the session; the hard line on the account browser is the ports' fail-closed credential rule, not this switch).
 */
export function accountSolverArmedFromSettings(readSettings, env = process.env) {
  let challenge;
  try { challenge = readSettings().engine.challenge; } catch { challenge = undefined; }
  return accountSolverArmed(challenge, env);
}

/**
 * The identity kernel's wall hook, whole: a challenge its patient wait left standing (not a block) meets the solver when the switch
 * is on and the local models bind; every port set is released inside solveAccountWall before it returns, and only THEN is the person
 * line (H7) computed, from the wall as it now stands. Disarmed, passive or no models: no port is issued and the line is the same as
 * before this change.
 */
export async function meetStandingAccountWall({ wall, readSettings, env = process.env, modelsFor, run, personLine }) {
  const settle = current => ({ wall: current, line: personLine(current) });
  if (wall === null || wall.cleared || wall.kind === 'block' || wall.now === 'block') return settle(wall);
  if (!accountSolverArmedFromSettings(readSettings, env)) return settle(wall);
  let models = null;
  try { models = modelsFor(); } catch { models = null; }
  if (!models) return settle(wall);
  let solved;
  try { solved = await run(models); } catch { solved = { attempts: 0, cleared: false } }
  const cleared = solved?.cleared === true;
  return settle(Object.freeze({ ...wall, cleared, solver: { attempts: Number.isSafeInteger(solved?.attempts) ? solved.attempts : 0, cleared } }));
}
