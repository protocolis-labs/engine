// Owner-local issuer. start() is called ONLY by the negotiated private native
// admission path after ordinary session admission, never by driveStart, model
// commands, page fields or the public operation schema. That caller precondition
// is not authenticated by the syntax checks here.
import { createFinalFinishContinuations } from './final-finish-continuation.mjs';

const id = value => typeof value === 'string' && /^[A-Za-z0-9_-]{1,128}$/u.test(value);
const consumer = value => typeof value === 'string' && value.trim().length > 0 && value.length <= 128;
const instant = value => Number.isFinite(value) && value >= 0;

export function createFinalFinishIssuer({ binding, clock = Date.now, nonce, maxRuns = 4096 } = {}) {
  const lifetime = createFinalFinishContinuations({ binding, clock, ...(nonce ? { nonce } : {}) });
  // No eviction: a retired run must never buy another continuation by replaying
  // a once-admitted start. At capacity, new runs use the ordinary finish path.
  const seen = new Set();
  const limit = Number.isSafeInteger(maxRuns) && maxRuns > 0 ? maxRuns : 0;
  let current = null, closed = false, lastTime = null;
  const now = () => {
    let at;
    try { at = clock(); } catch { closed = true; lifetime.close(); return null; }
    if (!instant(at) || lastTime !== null && at < lastTime) { closed = true; lifetime.close(); return null; }
    lastTime = at;
    return at;
  };
  const live = value => {
    const at = now();
    return !closed && current && value?.runId === current.runId
      && value?.consumerId === current.consumerId && at !== null && at < current.deadlineAtMs;
  };
  return Object.freeze({
    start({ runId, consumerId, deadlineAtMs, protocol } = {}) {
      if (protocol !== 1 || !id(runId) || !consumer(consumerId) || !instant(deadlineAtMs)) return false;
      const at = now();
      if (at === null || deadlineAtMs <= at) return false;
      if (current?.runId === runId) {
        // Retries cannot extend the original allowance or resurrect close().
        return !closed && current.consumerId === consumerId && current.deadlineAtMs === deadlineAtMs
          && at < current.deadlineAtMs;
      }
      if (seen.has(runId) || seen.size >= limit) return false;
      seen.add(runId);
      if (!lifetime.start(runId, consumerId)) return false;
      current = Object.freeze({ runId, consumerId, deadlineAtMs });
      closed = false;
      return true;
    },
    stage({ runId, consumerId, actionable, restore } = {}) {
      if (actionable !== true || !live({ runId, consumerId })) return null;
      return lifetime.stage({ runId, consumerId, deadlineAtMs: current.deadlineAtMs, restore });
    },
    reset(reason) {
      lifetime.reset(reason);
      if (reason !== 'accepted_finish') { closed = true; lifetime.close(); }
    },
    arm(ticket) {
      if (!live(current)) return null;
      return lifetime.arm(ticket);
    },
    admit({ runId, consumerId, token } = {}) {
      return Boolean(live({ runId, consumerId }) && lifetime.admit({ runId, consumerId, token }));
    },
    close() { closed = true; lifetime.close(); },
  });
}
