// One private context per independent drive. No capsule is placed in model
// messages, public receipts, or the provider request. Async-local scope follows
// hidden writer/chooser calls without making model commands admission authority.
import { AsyncLocalStorage } from 'node:async_hooks';
import { createFinalFinishWindow } from './final-finish-window.mjs';
import { finalFinishReplyCapsule } from './final-finish-transport.mjs';

const providerScope = new AsyncLocalStorage();
const stopped = () => Object.assign(new Error('final_finish_stopped'), { code: 'final_finish_stopped' });
const validTime = value => Number.isFinite(value) && value >= 0;
const readOnly = command => command && typeof command === 'object' && !Array.isArray(command)
  && command.then === undefined && (['describe', 'status', 'help', 'screenshot', 'image'].includes(command.op)
    || ['read', 'find', 'extract'].includes(command.op) && command.show === false);

export function finalFinishPossiblyChanging(commands) {
  // Unknown and nested commands are conservative. The caller must pass the
  // actual expanded batch, not only its first visible operation.
  return !Array.isArray(commands) || commands.length === 0 || !commands.every(readOnly);
}

export function withFinalFinishRun(run, perform) { return providerScope.run(run, perform); }
export function currentFinalFinishRun() {
  const held = providerScope.getStore();
  return (typeof held === 'function' ? held() : held) ?? null;
}

export function createFinalFinishRun({ runId, deadlineAtMs, clock = Date.now,
  setTimer = setTimeout, clearTimer = clearTimeout } = {}) {
  const window = createFinalFinishWindow({ deadlineAtMs });
  const abort = new AbortController();
  let engaged = false, capsule = null, lastTime = null, terminal = false;
  // WALLRULE0104 (main, 16 Nov; one rule for the whole-run wall, the 45 s window and the capsule's expiry, 18:37Z): when the
  // last engaged dispatch that carried a finish (B's request) left, read from THIS run's own clock at the send (dispatch()
  // below); null otherwise, and null again when that dispatch throws or rejects. No caller can supply it: accept() takes
  // no send time, and a command's own fields are never read for it.
  let finishSentAt = null, finishSent = null;
  const now = () => {
    let at;
    try { at = clock(); } catch { at = NaN; }
    if (!validTime(at) || lastTime !== null && at < lastTime) { close('invalid_time'); return null; }
    lastTime = at;
    return at;
  };
  function close(reason) {
    terminal = true;
    if (!abort.signal.aborted) abort.abort();
    return engaged ? window.stop(reason) : null;
  }
  const remaining = () => {
    if (!engaged) return Infinity;
    const at = now(), until = window.snapshot().deadlineAtMs;
    if (terminal || at === null || !validTime(until) || at >= until) { close('deadline'); return 0; }
    return until - at;
  };
  // The time left, read without closing the run (a reply the caller may still keep is judged before anything closes).
  const timeLeft = () => {
    const at = now(), until = window.snapshot().deadlineAtMs;
    return at === null || !validTime(until) ? 0 : until - at;
  };
  // `sentFinish`: this is a dispatch carrying a finish that left before the deadline (B's request). WALLRULE0104: its reply,
  // once in hand, is kept even when the clock then reads at or after the deadline (it is judged by when it left, in accept
  // below). A reply still pending when the deadline timer fires is not waited for, and nothing is sent after the deadline.
  // `keepLate` (main's R2): the caller's test of whether a reply in hand at or after the deadline is an answer it accepts.
  // Given and false, the run ends at the deadline exactly as before (stop 'deadline', the reply dropped), so a late reply
  // that is not accepted keeps the base's record. Not given: the reply is kept for accept() to judge by its send time.
  const bounded = (perform, { sentFinish = false, keepLate } = {}) => {
    if (terminal) return Promise.reject(stopped());
    // Exact original return/promise identity on silent/pre-A paths.
    if (!engaged) return perform();
    const left = remaining();
    if (!(left > 0)) return Promise.reject(stopped());
    let timer;
    const timeout = new Promise((_, reject) => {
      timer = setTimer(() => { close('deadline'); reject(stopped()); }, left);
    });
    let work;
    try { work = Promise.resolve(perform(abort.signal)); }
    catch (error) { clearTimer(timer); throw error; }
    // Promise.race installs rejection handling on late work. Its result cannot
    // change A/B after close, even if an underlying transport ignores abort.
    return Promise.race([work, timeout]).then(value => {
      if (terminal || !sentFinish) { if (!(remaining() > 0)) throw stopped(); return value; }
      if (typeof keepLate === 'function' && !(timeLeft() > 0)) {
        let kept = false;
        try { kept = keepLate(value) === true; } catch { kept = false; }
        if (!kept) { close('deadline'); throw stopped(); }
      }
      return value;
    }).finally(() => clearTimer(timer));
  };
  return Object.freeze({
    accept(accepted, reply, { budgetAvailable = true, callerDeadlineAtMs = deadlineAtMs,
      changedAfterAcceptance = false } = {}) {
      if (terminal) return { kind: 'terminal' };
      const at = now();
      if (at === null) return { kind: 'silent' };
      if (engaged) {
        const result = window.accept(accepted, { now: at, sentAt: finishSentAt });
        if (result === 'later') { terminal = true; abort.abort(); return { kind: 'later' }; }
        close('deadline'); return { kind: 'terminal' };
      }
      const held = finalFinishReplyCapsule(reply);
      const observation = reply?.finalFinishObservation;
      if (!held || held.runId !== runId || !(held.expiresAtMs > at)
        || typeof observation !== 'string' || !observation.trim()
        || !validTime(callerDeadlineAtMs) || callerDeadlineAtMs <= at || budgetAvailable !== true)
        return { kind: 'silent' };
      if (window.accept(accepted, { now: at, changedAfterAcceptance }) !== 'first') return { kind: 'silent' };
      if (!window.remind({ now: at, continuationValid: true, budgetAvailable,
        continuationDeadlineAtMs: Math.min(held.expiresAtMs, callerDeadlineAtMs) })) return { kind: 'silent' };
      capsule = held;
      engaged = true;
      return { kind: 'remind', observation };
    },
    engaged: () => engaged,
    remaining,
    continuation: () => engaged && !terminal && remaining() > 0 ? capsule : null,
    signal: abort.signal,
    // Called synchronously at each physical provider fetch. A speculative
    // fourth hedge is suppressed without invalidating an admitted third call.
    admitModel({ optional = false, budgetAvailable = true } = {}) {
      if (terminal) return false;
      if (!engaged) return true;
      if (!(remaining() > 0)) return false;
      if (optional && window.snapshot().modelInvocations >= 3) return false;
      const admitted = window.beforeModel({ now: now(), budgetAvailable });
      if (!admitted) close('model_admission');
      return admitted;
    },
    dispatch(commands, perform, { budgetAvailable = true, keepLate } = {}) {
      if (terminal) return Promise.reject(stopped());
      if (!engaged) return perform();
      finishSentAt = null; finishSent = null;
      const at = remaining() > 0 ? now() : null;
      if (at === null || !window.beforeDispatch({ now: at, budgetAvailable,
        possiblyChanging: finalFinishPossiblyChanging(commands) })) {
        close('dispatch_admission'); return Promise.reject(stopped());
      }
      const sentFinish = Array.isArray(commands) && commands.some(command => command?.op === 'finish');
      if (!sentFinish) return bounded(perform);
      // The send time is `at`: this run's clock, read by now() as the dispatch is admitted.
      const stamp = {};
      finishSentAt = at; finishSent = stamp;
      const forget = error => { if (finishSent === stamp) { finishSentAt = null; finishSent = null; } throw error; };
      let pending;
      try { pending = bounded(perform, { sentFinish, keepLate }); } catch (error) { forget(error); }
      return pending.catch(forget);
    },
    wait: bounded,
    stop: close,
    snapshot: () => window.snapshot(),
  });
}
