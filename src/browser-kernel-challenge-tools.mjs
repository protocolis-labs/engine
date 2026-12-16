import { firstVisitChallengeBudget } from './pure/challenge-lessons.mjs';
// Challenge Toolset — one registry, many tools, no single point of bets.
// Site-neutral by construction: challenge CLASSES (what the surface is),
// never site names. Each class maps to an ordered chain of tools the
// engine already has or has deliberately planned; the owner consults the
// registry to report which chain applies and what remains unplanned.
// Adding a tool is an additive registry entry plus its implementation —
// the engine never wedges itself onto one mechanism.
import { createHash } from 'node:crypto';

import { hasDemandWording, isWalledState } from './browser-kernel-wall-vocabulary.mjs';

// The one answer to "is this surface still a wall?" (bot_challenge or captcha),
// re-exported so callers of the toolset never define their own.
export { isWalledState };

export const CHALLENGE_TOOLSET_SCHEMA = 'apc-challenge-toolset.v1';

export class BrowserKernelChallengeToolsetError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelChallengeToolsetError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelChallengeToolsetError(code, message);
}

const TOOL_STATUS = new Set(['active', 'planned']);

function frozenTool(tool) {
  if (!tool || typeof tool !== 'object') {
    fail('challenge_tool_invalid', 'a tool entry must be a record');
  }
  const { id, appliesTo, kind, status, notes } = tool;
  if (typeof id !== 'string' || !/^[a-z][a-z0-9-]{1,63}$/u.test(id)) {
    fail('challenge_tool_invalid', 'tool ids are bounded kebab-case');
  }
  if (!['scored_challenge', 'interactive_challenge', 'captcha', 'any'].includes(appliesTo)) {
    fail('challenge_tool_invalid', 'appliesTo must name a challenge class');
  }
  if (!['avoidance', 'handling', 'escalation'].includes(kind)) {
    fail('challenge_tool_invalid', 'kind must be avoidance, handling, or escalation');
  }
  if (!TOOL_STATUS.has(status)) {
    fail('challenge_tool_invalid', 'status must be active or planned');
  }
  return Object.freeze({
    id, appliesTo, kind, status,
    notes: typeof notes === 'string' ? notes.slice(0, 280) : '',
  });
}

// The registry. Every entry is either shipped machinery or a deliberately
// named, deliberately unplanned future tool — the registry is the honest
// map of what the engine can and cannot yet do about walls.
const REGISTRY = Object.freeze([
  frozenTool({
    id: 'driver-hardening', appliesTo: 'any', kind: 'avoidance', status: 'active',
    notes: 'Patchright hardened driver (Apache-2.0) as the default: removes the '
      + 'CDP Runtime.enable/Console.enable startup leaks anti-bots fingerprint '
      + 'before any page script runs.',
  }),
  frozenTool({
    id: 'session-state-persistence', appliesTo: 'any', kind: 'avoidance', status: 'active',
    notes: 'Cookie-state layer persists the engine\'s own earned reputation '
      + 'across owner restarts; no personal browser or IP data is carried.',
  }),
  frozenTool({
    id: 'arrival-warmth', appliesTo: 'any', kind: 'avoidance', status: 'active',
    notes: 'Bounded warm arrival and staged reading-rhythm dwell on first '
      + 'origin visits; priming orchestrates both before protected surfaces.',
  }),
  frozenTool({
    id: 'challenge-patience', appliesTo: 'scored_challenge', kind: 'handling', status: 'active',
    notes: 'Bounded poll (3 s intervals) inside a wall-clock deadline before '
      + 'reporting a challenge; scored challenges frequently self-clear. The '
      + 'deadline is per-origin: see challengePatienceBudget.',
  }),
  frozenTool({
    id: 'wall-dwell-reentry', appliesTo: 'scored_challenge', kind: 'handling', status: 'active',
    notes: 'Dwell genuinely ON the challenge surface, then re-enter the same '
      + 'URL — the wall page is itself the telemetry collector whose entropy '
      + 'clears it. Bounded to two cycles, each compressed into whatever of '
      + 'the patience deadline remains.',
  }),
  frozenTool({
    id: 'root-first-rearrival', appliesTo: 'scored_challenge', kind: 'handling', status: 'active',
    notes: 'Once a wall that announces its work has run its exchange and gone quiet, re-arrive '
      + 'through the origin root, the way a visitor does. At most once per origin per session, '
      + 'counted only when the root is not walled, paid from the gate deadline.',
  }),
  frozenTool({
    id: 'sustained-gesture-hold', appliesTo: 'interactive_challenge', kind: 'handling', status: 'active',
    notes: 'Press-and-hold affordances performed through validated control '
      + 'handles with trusted-input drift. Effective against widgets that '
      + 'accept the gesture; vendors scoring session history may decline.',
  }),
  frozenTool({
    id: 'widget-activation', appliesTo: 'interactive_challenge', kind: 'handling', status: 'active',
    notes: 'Checkbox-widget actuator: discovery by bounded vocabulary '
      + '(verify-you-are-human family, deformity-tolerant) across frames, '
      + 'uniqueness-gated registration as a widget_activation control, and '
      + 'a trusted-mouse click performer. Applied AUTOMATICALLY by the '
      + 'challenge gate in evidence order (patience, dwell/re-entry, '
      + 'checkbox, hold, second kernel); the agent-facing op remains as a '
      + 'manual override.',
  }),
  frozenTool({
    id: 'alternate-kernel', appliesTo: 'interactive_challenge', kind: 'handling', status: 'active',
    notes: 'The Firefox kernel lane (camoufox-js, MPL-2.0): a hardened '
      + 'second browser inside the main engine for challenge backends that '
      + 'reject the Chromium context server-side (telemetry 401 before any '
      + 'widget renders). Canonical lane routing — one engine, two kernels, '
      + 'selection by evidence.',
  }),
  frozenTool({
    id: 'captcha-solver', appliesTo: 'captcha', kind: 'handling', status: 'active',
    notes: 'The engine\'s own complex-challenge machinery: local zero-shot '
      + 'classification (CLIP ViT-B/32 q8) and detection (OWL-ViT b32 q8) '
      + 'for image grids and point-select, deterministic Sobel/NCC geometry '
      + 'for jigsaw sliders, a bounded three-attempt retry loop per arrival, '
      + 'all offline and sha-pinned under engine state. Runs only under the '
      + 'person\'s engine.challenge.autoSolve setting; answers emit through '
      + 'the CHALLENGEVIEW20 input performer. No vendor, site or service '
      + 'names anywhere in the chain. See src/pure/challenge-solver.spec.md.',
  }),
  frozenTool({
    id: 'external-solver-handoff', appliesTo: 'captcha', kind: 'escalation', status: 'planned',
    notes: 'Typed handoff to solver authority for the captcha class. In-house '
      + 'policy: no paid third-party solver services; an open-source '
      + 'integrated solver would register here as handling instead. '
      + 'The integrated solver above now covers this class; a handoff '
      + 'remains the escalation shape if a person-owned service ever '
      + 'enters policy.',
  }),
]);

const CHAIN_ORDER = Object.freeze(['avoidance', 'handling', 'escalation']);

// The discriminator that separates the two wall classes on FIRST sight, before
// any tool has run. A wall that ANNOUNCES its own work is scored: waiting is the
// tool that clears it. A wall that DEMANDS an action of the visitor is
// interactive, and the scored tools are registered `appliesTo: scored_challenge`
// precisely because they do not help there. The words themselves live in the
// shared wall vocabulary (its demand subset) and nowhere else, so the judge of
// "walled" and the judge of "interactive" cannot drift apart. No site names, no
// vendor markers, no selectors.

export function challengeChainFor(challengeClass) {
  if (arguments.length !== 1
    || !['scored_challenge', 'interactive_challenge', 'captcha'].includes(challengeClass)) {
    fail('challenge_class_invalid', 'chain lookup requires a challenge class');
  }
  const applicable = REGISTRY.filter(tool => tool.appliesTo === challengeClass || tool.appliesTo === 'any');
  const chain = [];
  for (const kind of CHAIN_ORDER) {
    for (const tool of applicable.filter(tool => tool.kind === kind)) {
      chain.push(tool);
    }
  }
  return Object.freeze(chain);
}

/**
 * How much of the earning loop an origin's recorded history buys it.
 *
 * Dwell-then-re-enter is what EARNS a clearance cookie: the wall page is
 * itself the telemetry collector whose entropy clears it, and the cookie it
 * drops is what makes every later visit arrive pre-cleared. So the loop is
 * never skipped on the strength of how a wall words itself — that is a guess
 * made before anything has been tried, and it costs the one visit that pays
 * for all the others.
 *
 * Selectivity comes from evidence instead:
 *   - an origin whose wall has CLEARED here is known to be earnable: full loop;
 *   - an unknown origin is a FIRST visit, the visit on which the clearance has
 *     to be earned: full loop;
 *   - an origin whose wall STOOD keeps the full loop; its record can add
 *     alternate-kernel advice but cannot subtract effort.
 *
 * The caller cuts the window shorter still when the loop stops moving the
 * surface at all — progress, not vocabulary, ends it early.
 */
export function challengePatienceBudget(recordedOutcome) {
  if (arguments.length !== 1
    || !(recordedOutcome === null || recordedOutcome === 'cleared' || recordedOutcome === 'stood')) {
    fail('challenge_outcome_invalid', 'a patience budget needs a recorded outcome, cleared, stood or null');
  }
  // The window is a CEILING on hope, not a wait: a wall that clears exits the
  // moment it does, so this figure is only ever spent in full on a wall that
  // never clears. It was 48 s, inherited, and while the budget was a tally of
  // sleeps rather than a deadline it actually cost around 77 s of wall clock.
  // With an honest deadline the figure can be what it claims, and half of it
  // still leaves room for both dwell-and-re-enter cycles (each compresses into
  // whatever remains) plus polling — which covers a self-clearing challenge,
  // the class where waiting is what works.
  //
  // NOT YET VALIDATED: what fraction of clearable walls clear after 24 s. That
  // needs origins whose walls actually clear, measured over time; the hardest
  // one on record clears at neither figure. Treat 24 s as a defensible halving
  // with the mechanism made honest, not as a tuned optimum.
  return Object.freeze({ patienceWindowMs: 24_000, dwellBudget: 2 });
}

// First-visit machine calibration only; site and shape evidence size nothing.
export const PATIENCE_CALIBRATION = Object.freeze({
  coldWindowMs: 24_000,
  stoodWindowMs: 24_000, // Compatibility constant; stood no longer selects a separate budget.
  factor: 1.5,
  originMinSamples: 3,
  machineMinSamples: 8,
  knownFloorMs: 8_000,
  knownCeilingMs: 36_000,
  unknownFloorMs: 12_000,
  unknownCeilingMs: 24_000,
});

// Every history receives main's first-visit window and two cycles.
export function patienceBudgetFor({ machineClearTimesMs = [] } = {}) {
  return Object.freeze(firstVisitChallengeBudget({ machineClearTimesMs, calibration: PATIENCE_CALIBRATION }));
}

export function challengeToolsetDigest() {
  return createHash('sha256').update(`APC-CHALLENGE-TOOLSET-V1\u0000${
    REGISTRY.map(tool => `${tool.id}:${tool.appliesTo}:${tool.kind}:${tool.status}`).join('\n')
  }`).digest('hex');
}

export function describeChallengeToolset() {
  return Object.freeze({
    schema: CHALLENGE_TOOLSET_SCHEMA,
    digest: challengeToolsetDigest(),
    tools: REGISTRY,
    chains: Object.freeze({
      scored_challenge: challengeChainFor('scored_challenge'),
      interactive_challenge: challengeChainFor('interactive_challenge'),
      captcha: challengeChainFor('captcha'),
    }),
  });
}

/**
 * Selection intelligence: classify a live challenge surface from observed
 * evidence — never from site names — and return the executable decision.
 * Discriminators, in evidence order:
 *   - an explicit captcha state is the captcha class;
 *   - a registered hold affordance proves an interactive widget accepted
 *     our context far enough to render one;
 *   - interactive-challenge vocabulary in the surface text (press-and-hold,
 *     perform-and-verify widgets) marks the interactive class even without
 *     a registered affordance;
 *   - anything else that classified as a challenge is scored: patience,
 *     dwell, and warmth are the proven tools there.
 * The returned plan names the tools to run in order, the tools that are
 * deliberately unavailable (with blockers), and the kernel the work
 * should run on once the chrome kernel is exhausted.
 */
export function resolveChallengePlan(evidence) {
  if (arguments.length !== 1 || !evidence || typeof evidence !== 'object') {
    fail('challenge_evidence_invalid', 'resolution requires an evidence record');
  }
  if (!isWalledState(evidence.state)) {
    return Object.freeze({
      challengeClass: null, applies: false,
      plan: [], unavailable: [], kernel: 'chrome',
    });
  }
  if (evidence.state === 'captcha') {
    return Object.freeze({
      challengeClass: 'captcha', applies: true,
      plan: challengeChainFor('captcha').filter(tool => tool.status === 'active').map(tool => tool.id),
      unavailable: challengeChainFor('captcha').filter(tool => tool.status === 'planned').map(tool => tool.id),
      kernel: 'chrome',
    });
  }
  const text = `${evidence.surfaceText ?? ''}`.slice(0, 2_000);
  // Outcome evidence outranks vocabulary: a challenge that carries
  // scored-looking text but has ALREADY survived the full scored chain
  // (patience, wall-dwell, re-entry — all executed before this resolver
  // saw it) behaves as the harder class regardless of its wording.
  // A probe that reads the page in an isolated world reports `demand` without
  // handing the text over; either form of the evidence decides the same way.
  const interactive = evidence.holdControlRegistered === true
    || evidence.survivedScoredTools === true
    || evidence.demand === true
    || hasDemandWording(text);
  const challengeClass = interactive ? 'interactive_challenge' : 'scored_challenge';
  const chain = challengeChainFor(challengeClass);
  return Object.freeze({
    challengeClass,
    applies: true,
    plan: chain.filter(tool => tool.status === 'active').map(tool => tool.id),
    unavailable: chain.filter(tool => tool.status === 'planned').map(tool => tool.id),
    // Scored challenges clear on the chrome kernel; an interactive wall
    // that survives its handling tools routes the read to the firefox
    // kernel lane — same engine, alternate kernel, evidence-driven.
    kernel: challengeClass === 'interactive_challenge' ? 'chrome-then-firefox' : 'chrome',
  });
}
