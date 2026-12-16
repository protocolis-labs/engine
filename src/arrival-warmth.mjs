// WARMASYNC (17 Oct 2026): the arrival warmth a navigate leaves for after its reply.
//
// A navigate onto an origin the session has not warmed remembers that origin; the reply's writer
// starts the warmth — one gesture (the runtime's arrival motion) on its own bound, chained like every
// gesture so the next action waits for it (settleGestures). Marking happens only where the motion
// ran: an origin is warm once its motion completed or ran to its own deadline; one cut short (a
// navigation under it, an abort, an unhealthy page) is not marked, and the next visit gets its motion.
// One origin at a time: a later navigate in the same reply window replaces an earlier one that never
// started, and the replaced origin is not marked either.
// `enabled()` false (the person turned the motion off, engine.presentation.arrivalMotion): nothing starts, the origin is
// not marked (it gets its motion when the switch is on again).
export function createArrivalWarmth({ warmedOrigins, gesture, warmArrival, boundMs = 12_000, now = Date.now, enabled = () => true }) {
  let pending = null;
  return {
    // The origin a navigate just landed on. Returns true when it is kept for the reply's cue.
    remember(origin) {
      if (typeof origin !== 'string' || origin.length === 0 || warmedOrigins.has(origin)) return false;
      pending = origin;
      return true;
    },
    pending: () => pending,
    // The reply's cue: the remembered origin's motion begins, chained after any gesture in flight.
    // Returns the origin started, or null when nothing was pending.
    start() {
      const origin = pending;
      pending = null;
      if (origin === null || warmedOrigins.has(origin) || !enabled()) return null;
      const deadlineAtMs = now() + boundMs;
      gesture(async signal => {
        if (warmedOrigins.has(origin)) return null;
        const outcome = await warmArrival({ deadlineAtMs, signal });
        if (outcome?.completed === true || outcome?.stoppedBecause === 'deadline') warmedOrigins.add(origin);
        return outcome;
      }).catch(() => {});
      return origin;
    },
  };
}
