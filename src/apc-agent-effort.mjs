// Invocation-private reasoning requests. No page text, timers, model calls, browser actions, provider selection or
// task-budget authority lives here.
export const AGENT_EFFORT_MODES = Object.freeze(['auto', 'legacy', 'default', 'low', 'medium', 'high', 'xhigh']);
export const validAgentEffortMode = value => AGENT_EFFORT_MODES.includes(value);

// AGENTRAMP36 (agent-effort-v2, mode auto only): v1 exactly unless the loop hands the router the thresholds (`ramp`, the
// agentRampTable) and, with each call, how many of the big model's OWN turns are COMPLETED (`done`: turns that happened
// and qualified; the call being made is never counted, since its outcome is not known yet). Then, on the route's own
// levels (low, medium, high; never xhigh), behind the one gate (pure/gearbox.mjs):
//   NEVER complex (`known` short or medium): v1, the whole of it, and the v1 receipt, at any length.
//   KNOWN complex (`known` long: declared, or the chooser's multi): the run starts at the level the drive read for it;
//          `default` (the provider's own, never mapped onto a named level) is then held for the whole run. From a named
//          start the floor rises as below, and a check call runs one level up: the call after the engine handed back
//          unmet conditions (`check('handback')`) at once, the call after a correction prompt for an unverified answer
//          (`check('correction')`) only once the floor has risen in the run.
//   PROVEN complex (nothing known; more than floorAfterCalls[0] of the big model's own turns completed, so its 9th, with
//          no finish accepted): the floor only. Once more than each of floorAfterCalls of its own turns are completed,
//          while no finish has been accepted, the floor rises one level, never down (no middle level: low then high; no
//          levels: nothing). Proof and each rise are committed at the first call made AFTER the qualifying turn (the 9th
//          and the 17th completed: the raised level is first sent on the 10th and the 18th call), so the record never
//          claims a turn that did not happen. It is outside the difficulty raise's cap of 4 raised calls. No check raise,
//          and nothing outside this router changes.
// The call limit is the loop's own and never moves. The receipt stays agent-effort-v1 while no level was set or moved by
// these rules (so always with the gate shut, and on a route with no level to rise to); once one was it says
// agent-effort-v2 and what happened, in the big model's own completed-turn numbers (`provenAt: 9`, `floorRose: [9, 17]`).
const LADDER = ['low', 'medium', 'high'];
const START_LEVELS = ['default', ...LADDER];
const plain = value => value !== null && typeof value === 'object' && !Array.isArray(value) && Object.getPrototypeOf(value) === Object.prototype;
const keysIn = (value, keys) => Object.keys(value).every(key => keys.includes(key));
const validKnown = known => known === undefined || plain(known) && (['short', 'medium'].includes(known.shape) ? keysIn(known, ['shape'])
  : known.shape === 'long' && keysIn(known, ['shape', 'source', 'effort']) && ['declared', 'chooser'].includes(known.source)
    && START_LEVELS.includes(known.effort));
const callNumber = value => Number.isSafeInteger(value) && value > 0;
const turnCount = value => Number.isSafeInteger(value) && value >= 0;
const validRamp = ramp => ramp === undefined || plain(ramp) && Array.isArray(ramp.floorAfterCalls)
  && ramp.floorAfterCalls.every((call, i, all) => callNumber(call) && (i === 0 || call > all[i - 1]));

export function createAgentEffortRouter({ mode = 'legacy', legacyEffort = 'default', levels = [], known, base = 'low' } = {}, ramp) {
  if (!validAgentEffortMode(mode) || !['default', 'low'].includes(legacyEffort) || !['low', 'default'].includes(base)
    || !Array.isArray(levels) || !validKnown(known) || !validRamp(ramp)) throw new TypeError('agent_effort_config');
  const supported = ['low', 'medium', 'high'].filter(level => levels.includes(level));
  // SOLSTART (0.10.1): `base` 'default' (a family row's autoBase) starts mode auto at the provider's default where v1 starts at
  // low: the held default of a route with no low level (no difficulty raise, floor rise or check raise). A known start keeps its own.
  const low = base === 'low' && supported.includes('low');
  const requests = { default: 0, low: 0, medium: 0, high: 0, xhigh: 0 };
  const signals = { planning: 0, changed: 0, blocked: 0 };
  let difficulties = 0, changed = 0, elevated = 0, last = null, lastWireEffort = 'unknown';
  const ladder = LADDER.filter(level => supported.includes(level));
  const rung = level => ladder.indexOf(level);
  const startFrom = known?.shape === 'long' ? known : null;
  // A named start the route lacks is the next level up it has (else its top).
  const above = startFrom && startFrom.effort !== 'default' ? ladder.findIndex(level => LADDER.indexOf(level) >= LADDER.indexOf(startFrom.effort)) : 0;
  const startAt = above >= 0 ? above : ladder.length - 1;
  // The provider's default is held when the start says so, or (as v1) on a route with no low level.
  const holdDefault = startFrom ? startFrom.effort === 'default' || ladder.length === 0 : !low;
  const ramped = { floor: startAt, floorRose: [], checkRaised: 0, checkPending: null, provenAt: null };
  // CONVERGE36 (the gate, pure/gearbox.mjs, as the router holds it). `never`: the router is v1 exactly. `startFrom`: KNOWN
  // complex from the first call. `provenAt`: PROVEN, only with nothing known, once more than floorAfterCalls[0] of the
  // big model's own turns are completed with no finish accepted (`done` is that completed count; the loop keeps it).
  const never = known?.shape === 'short' || known?.shape === 'medium';
  const v2 = mode === 'auto' && ramp !== undefined && !never;
  const complex = () => v2 && (startFrom !== null || ramped.provenAt !== null);
  const acted = () => v2 && (startFrom !== null || ramped.floorRose.length > 0 || ramped.checkRaised > 0);
  return Object.freeze({
    next(done, accepted = false) {
      let effort = mode === 'legacy' ? legacyEffort : mode;
      if (mode === 'auto' && v2 && turnCount(done)) {
        if (known === undefined && ramped.provenAt === null && accepted !== true && ramp.floorAfterCalls.length > 0 && done > ramp.floorAfterCalls[0]) ramped.provenAt = done;
        effort = rampNext(done, accepted === true);
      }
      else if (mode === 'auto') {
        effort = low ? 'low' : 'default';
        if (effort === 'low' && difficulties >= 2 && elevated < 4) {
          effort = difficulties >= 3 && supported.includes('high') ? 'high'
            : supported.includes('medium') ? 'medium' : supported.includes('high') ? 'high' : 'low';
          if (effort !== 'low') elevated++;
        }
      }
      requests[effort]++; last = effort;
      return effort;
    },
    observe(signal) {
      if (!Object.hasOwn(signals, signal)) throw new TypeError('agent_effort_signal');
      signals[signal]++;
      if (signal === 'planning') { difficulties = Math.min(3, difficulties + 1); changed = 0; }
      else if (signal === 'changed') {
        if (++changed >= 2) difficulties = 0;
      } else { difficulties = 0; changed = 0; }
    },
    check(kind) {
      if (v2 && ['handback', 'correction'].includes(kind) && ramped.checkPending !== 'handback') ramped.checkPending = kind;
    },
    response(effort) {
      lastWireEffort = Object.hasOwn(requests, effort) ? effort : 'unknown';
    },
    snapshot() {
      return { policy: acted() ? 'agent-effort-v2' : 'agent-effort-v1', mode, ...(mode === 'auto' && base === 'default' ? { base } : {}), last, callsByRequestedEffort: { ...requests }, signals: { ...signals },
        elevatedTurns: elevated, maxElevatedTurns: 4, lastWireEffort,
        evidence: 'logical_calls_and_last_response_wire_not_provider_verified',
        ...(acted() ? { start: { effort: holdDefault ? 'default' : ladder[startAt] ?? 'default', source: startFrom ? startFrom.source : 'none' },
          floorRose: [...ramped.floorRose], checkRaised: ramped.checkRaised, ...(ramped.provenAt !== null ? { provenAt: ramped.provenAt } : {}) } : {}) };
    },
  });
  // v2's level for this call: a held default, else the floor, v1's difficulty raise above it, a check call's raise.
  function rampNext(done, accepted) {
    const check = ramped.checkPending;
    ramped.checkPending = null;
    if (holdDefault || ladder.length === 0) return 'default';
    const floor = complex() ? Math.min(ladder.length - 1, startAt + ramp.floorAfterCalls.filter(after => done > after).length) : ramped.floor;
    if (!accepted && floor > ramped.floor) { ramped.floor = floor; ramped.floorRose.push(done); }
    let at = ramped.floor;
    // (counted toward the cap of 4 only when it lifts the call above the floor)
    if (difficulties >= 2 && elevated < 4) {
      const raised = rung(difficulties >= 3 && supported.includes('high') ? 'high'
        : supported.includes('medium') ? 'medium' : supported.includes('high') ? 'high' : 'low');
      if (raised > at) { at = raised; elevated++; }
    }
    // The check call's raise: a task KNOWN complex only (a proven run gets the floor and nothing else).
    if (startFrom !== null && (check === 'handback' || check === 'correction' && ramped.floorRose.length > 0) && at < ladder.length - 1) { at++; ramped.checkRaised++; }
    return ladder[at];
  }
}
