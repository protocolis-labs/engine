// Barrier weighing layer: the no-UI Challenge Broker's ContinuationPlan.
// Pure decision and ledger logic — probes are supplied by the caller, no
// I/O, no engine-resident site data. A lane is rankable only when its
// success is knowable before an attempt is spent; discovery-by-burning
// mechanisms are not engine lanes (2026-08-15 broker boundary, unchanged).
import { canonicalJson } from './canonical-json.mjs';

const PREFIX = 'browser_kernel_continuation_plan_';
const ORIGIN = /^https:\/\/[a-z0-9.-]+(?::[0-9]+)?$/u;

export class BrowserKernelContinuationPlanError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelContinuationPlanError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelContinuationPlanError(PREFIX + code, message);
}

// Fixed lane registry. witnessRank: 2 = full in-engine witness, 1 = external
// tool under its own card. predictedSuccess: deterministic lanes only.
const LANES = Object.freeze({
  challenge_free: Object.freeze({
    laneId: 'challenge_free', laneClass: 'engine', witnessRank: 2,
    predictedSuccess: 'deterministic', latencyMs: 0,
  }),
  allowlist_cooperative: Object.freeze({
    laneId: 'allowlist_cooperative', laneClass: 'engine', witnessRank: 2,
    predictedSuccess: 'deterministic', latencyMs: 0,
  }),
  pat_clearance: Object.freeze({
    laneId: 'pat_clearance', laneClass: 'engine', witnessRank: 2,
    predictedSuccess: 'deterministic_when_offered', latencyMs: 1_000,
  }),
  carrier_resume: Object.freeze({
    laneId: 'carrier_resume', laneClass: 'engine', witnessRank: 2,
    predictedSuccess: 'deterministic', latencyMs: 1_000,
  }),
  tool_handoff: Object.freeze({
    laneId: 'tool_handoff', laneClass: 'external', witnessRank: 1,
    predictedSuccess: 'tool_governed', latencyMs: 10_000,
  }),
});

function exactRecord(value, keys, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    fail('input_invalid', `${field} is not an exact record`);
  }
  for (const key of Object.keys(value)) {
    if (!keys.includes(key)) fail('input_invalid', `${field}.${key} is not an admitted field`);
  }
  for (const key of keys) {
    if (!Object.hasOwn(value, key)) fail('input_invalid', `${field}.${key} is required`);
  }
  return value;
}

/**
 * Weigh the continuation lanes from non-burning probe results and produce
 * the ranked attempt order. The caller supplies probe outcomes; this module
 * owns only the decision.
 */
export function computeContinuationPlan(input) {
  if (arguments.length !== 1) fail('input_invalid', 'one exact plan input is required');
  exactRecord(input, [
    'schema', 'targetOrigin', 'challengeFree', 'allowlistedOrigins',
    'patOffered', 'carrierPresent', 'toolPermitted', 'timeBudgetMs', 'attemptBudget',
  ], 'plan input');
  if (input.schema !== 'apc-continuation-plan-input.v1'
    || !ORIGIN.test(input.targetOrigin)
    || typeof input.challengeFree !== 'boolean'
    || !Array.isArray(input.allowlistedOrigins)
    || input.allowlistedOrigins.some(origin => !ORIGIN.test(origin))
    || typeof input.patOffered !== 'boolean'
    || typeof input.carrierPresent !== 'boolean'
    || typeof input.toolPermitted !== 'boolean'
    || !Number.isSafeInteger(input.timeBudgetMs) || input.timeBudgetMs < 1
    || !Number.isSafeInteger(input.attemptBudget) || input.attemptBudget < 1
    || input.attemptBudget > 8) {
    fail('input_invalid', 'plan input is not canonical');
  }
  const allowlisted = new Set(input.allowlistedOrigins);
  const feasibility = Object.freeze({
    challenge_free: input.challengeFree === true,
    allowlist_cooperative: allowlisted.has(input.targetOrigin),
    pat_clearance: input.patOffered === true,
    carrier_resume: input.carrierPresent === true,
    tool_handoff: input.toolPermitted === true,
  });
  const rankedLanes = Object.values(LANES)
    .filter(lane => feasibility[lane.laneId])
    .sort((left, right) => right.witnessRank - left.witnessRank
      || left.latencyMs - right.latencyMs)
    .map(lane => lane.laneId);
  const planSha256Material = canonicalJson({
    schema: 'apc-continuation-plan.v1', targetOrigin: input.targetOrigin,
    feasibility, rankedLanes, timeBudgetMs: input.timeBudgetMs,
    attemptBudget: input.attemptBudget,
  });
  return Object.freeze({
    schema: 'apc-continuation-plan.v1',
    state: rankedLanes.length > 0 ? 'plan_computed' : 'provider_cooperation_required',
    targetOrigin: input.targetOrigin,
    feasibility,
    rankedLanes: Object.freeze(rankedLanes),
    attemptBudget: input.attemptBudget,
    timeBudgetMs: input.timeBudgetMs,
    attemptsUsed: 0,
    planDigest: canonicalJson(planSha256Material).length.toString(16) + 'x'
      + planSha256Material.length.toString(16),
    timeToClearedMs: null,
    candidateOnly: true,
    browserAuthority: false,
  });
}

/**
 * Record one lane outcome and advance the ledger. `outcome` is one of
 * cleared | failed. Cleared freezes the durable cleared state; failed
 * consumes budget and either advances to the next lane or returns the
 * durable terminal state for the remaining option set.
 */
export function advanceContinuationPlan(plan, input) {
  if (arguments.length !== 2) fail('input_invalid', 'plan advance requires plan and outcome');
  if (plan?.schema !== 'apc-continuation-plan.v1') {
    fail('state_invalid', 'continuation plan is detached');
  }
  exactRecord(input, ['laneId', 'outcome', 'elapsedMs'], 'attempt outcome');
  if (!Object.hasOwn(LANES, input.laneId) || !['cleared', 'failed'].includes(input.outcome)
    || !Number.isSafeInteger(input.elapsedMs) || input.elapsedMs < 0) {
    fail('input_invalid', 'attempt outcome is not canonical');
  }
  if (plan.state === 'cleared' || plan.state === 'budget_exhausted'
    || plan.state === 'provider_cooperation_required') {
    fail('state_invalid', 'continuation plan is already terminal');
  }
  const nextLane = plan.rankedLanes[plan.attemptsUsed];
  if (nextLane !== input.laneId) {
    fail('state_invalid', 'attempt outcome does not match the ranked lane order');
  }
  const attemptsUsed = plan.attemptsUsed + 1;
  const timeToClearedMs = input.outcome === 'cleared'
    ? (plan.timeToClearedMs ?? 0) + input.elapsedMs : null;
  if (input.outcome === 'cleared') {
    return Object.freeze({
      ...plan, state: 'cleared', attemptsUsed, timeToClearedMs,
      clearedVia: input.laneId,
    });
  }
  const remaining = plan.rankedLanes.length - attemptsUsed;
  if (attemptsUsed >= plan.attemptBudget || remaining === 0) {
    return Object.freeze({
      ...plan, state: remaining === 0 && plan.rankedLanes.at(-1) === 'tool_handoff'
        ? 'provider_cooperation_required' : 'budget_exhausted',
      attemptsUsed,
    });
  }
  return Object.freeze({ ...plan, attemptsUsed, nextLane: plan.rankedLanes[attemptsUsed] });
}
