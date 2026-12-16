// One controller belongs to one independent drive run, not to one agent stage.
// The caller shares this object across Standard/Adaptive stages and creates a
// new object only at an independent run boundary. No clock, I/O, model input,
// owner acceptance predicate, or continuation authority lives here.
const WINDOW_MS = 45_000;
const MODEL_INVOCATIONS = 3;
const time = value => Number.isFinite(value) && value >= 0;
const deadline = value => value === Infinity || time(value);
const plain = value => value !== null && typeof value === 'object'
  && (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null);
const words = value => typeof value === 'string' && value.length > 0;

function frozenCopy(value) {
  const copy = structuredClone(value), seen = new Set();
  const freeze = item => {
    if (item === null || typeof item !== 'object' || seen.has(item)) return item;
    if (!Array.isArray(item) && !plain(item)) throw new TypeError('final_finish_nonplain_result');
    seen.add(item);
    Object.values(item).forEach(freeze);
    return Object.freeze(item);
  };
  return freeze(copy);
}

/** Accepted results are supplied by the existing owner-acceptance path. Calling
 * accept does not verify an answer. continuationValid is likewise a trusted
 * caller verdict about a same-run, short-lived continuation, not an authority
 * this module issues. Never put its capsule in an answer or this record.
 *
 * Hook beforeModel immediately before a REAL model invocation (not a synthetic
 * engine turn). Hook beforeDispatch immediately before sending, before awaiting
 * anything; a throwing send keeps its mutation exposure. The caller decides
 * possiblyChanging using its complete expanded batch, including then commands.
 * Existing turn/step/no-progress/cost budgets supply budgetAvailable; deadlines
 * are absolute and must include any caller allowance/return-time reservation.
 */
export function createFinalFinishWindow({ deadlineAtMs = Infinity, callerDeadlineAtMs = Infinity } = {}) {
  const validOuter = deadline(deadlineAtMs) && deadline(callerDeadlineAtMs);
  const outer = validOuter ? Math.min(deadlineAtMs, callerDeadlineAtMs) : null;
  let state = 'active', firstAccepted = null, laterAccepted = null, result = null;
  let reminders = 0, modelInvocations = 0, beganAt = null, windowDeadline = null;
  let changedAfterAcceptance = false, returned = null, stopReason = null;
  let firstReceivedAt = null;
  let verifiedAToUnverifiedReturn = 0;

  const closeAdmission = reason => {
    state = 'stopped';
    stopReason ??= reason;
    return false;
  };
  const room = (now, budgetAvailable) => {
    if (state !== 'window') return false;
    if (budgetAvailable !== true) return closeAdmission('budget');
    if (!time(now) || now < beganAt) return closeAdmission('invalid_time');
    if (now >= windowDeadline) return closeAdmission('deadline');
    return true;
  };

  return Object.freeze({
    accept(accepted, { now, changedAfterAcceptance: changed = false, sentAt = null } = {}) {
      if (state !== 'active' && state !== 'window') return 'ignored';
      if (!plain(accepted) || typeof accepted.verified !== 'boolean'
        || !(words(accepted.answer) || Array.isArray(accepted.answer)
          && accepted.answer.length > 0 && accepted.answer.every(words))) return 'ignored';
      let saved;
      try { saved = frozenCopy(accepted); } catch { return 'ignored'; }
      if (!firstAccepted) {
        // Save A before any reminder work, even when its timing input is bad.
        firstAccepted = saved;
        firstReceivedAt = time(now) ? now : null;
        changedAfterAcceptance = changed === true;
        state = 'saved';
        return 'first';
      }
      // The third model invocation may still send commands and finish. Only a
      // new model invocation is blocked by that count; B is judged by time:
      // WALLRULE0104 (main, 16 Nov), by the time its request LEFT (`sentAt`, given
      // by the run for the dispatch that carried it), so a B sent before the
      // deadline is kept when its reply comes back at or after it. No `sentAt`
      // (none was sent through the run): judged by `now`, as before.
      const judgedAt = time(sentAt) && time(now) && sentAt <= now ? sentAt : now;
      if (!room(judgedAt, true)) return 'ignored';
      laterAccepted = saved;
      state = 'selected';
      return 'later';
    },

    first() { return firstAccepted ? frozenCopy(firstAccepted) : null; },

    remind({ now, continuationValid, continuationDeadlineAtMs = Infinity, budgetAvailable = true } = {}) {
      if (state !== 'saved' || reminders !== 0 || continuationValid !== true
        || budgetAvailable !== true || !validOuter || !time(now) || firstReceivedAt === null || now < firstReceivedAt
        || !deadline(continuationDeadlineAtMs)) return false;
      const until = Math.min(outer, continuationDeadlineAtMs, now + WINDOW_MS);
      if (!Number.isFinite(until) || now >= until) return false;
      beganAt = now;
      windowDeadline = until;
      reminders = 1;
      state = 'window';
      return true;
    },

    beforeModel({ now, budgetAvailable = true } = {}) {
      // No pre-A model request or baseline admission changes.
      if (state === 'active') return true;
      if (!room(now, budgetAvailable)) return false;
      if (modelInvocations >= MODEL_INVOCATIONS) return closeAdmission('model_invocations');
      modelInvocations++;
      return true;
    },

    beforeDispatch({ now, possiblyChanging, budgetAvailable = true } = {}) {
      if (state === 'active') return true;
      if (!room(now, budgetAvailable)) return false;
      // An unknown classification is conservatively possibly changing. A
      // later throw, timeout, or refusal cannot undo exposure at dispatch.
      if (possiblyChanging !== false) changedAfterAcceptance = true;
      return true;
    },

    stop(reason = 'stopped') {
      if (state === 'returned') return result ? frozenCopy(result) : null;
      stopReason ??= typeof reason === 'string' && /^[a-z][a-z0-9_]{0,63}$/u.test(reason) ? reason : 'stopped';
      if (laterAccepted) { result = laterAccepted; returned = 'later'; }
      else if (firstAccepted) {
        result = frozenCopy({ ...firstAccepted, verified: firstAccepted.verified && !changedAfterAcceptance });
        returned = 'first';
      }
      // Count a run once, including a timely B that is itself unverified.
      verifiedAToUnverifiedReturn = reminders === 1 && firstAccepted?.verified === true
        && result?.verified === false ? 1 : 0;
      state = 'returned';
      return result ? frozenCopy(result) : null;
    },

    snapshot() {
      return Object.freeze({ state, reminders, modelInvocations, deadlineAtMs: windowDeadline,
        firstVerified: firstAccepted?.verified ?? null, changedAfterAcceptance,
        returned, verifiedAToUnverifiedReturn, stop: stopReason });
    },
  });
}
