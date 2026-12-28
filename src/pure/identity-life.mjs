// Identity-browser lifecycle monitor. It mirrors warm-session lifetime rules while
// keeping account-specific activity and busy checks in the identity kernel.
import { effectiveDeadline, effectiveIdle, durationWords } from './session-life.mjs';

export const identityLifeClock = { now: Date.now, setInterval: (fn, ms) => setInterval(fn, ms), clearInterval: id => clearInterval(id) };

export function createIdentityLife({
  readEngine, openedAt, readBusy = () => false, onClose = () => {},
  clock = identityLifeClock, pollMs = 30_000, override,
  initialVisits = [], onError = () => {},
} = {}) {
  if (typeof readEngine !== 'function' || !Number.isFinite(openedAt)
    || typeof readBusy !== 'function' || typeof onClose !== 'function'
    || typeof clock?.now !== 'function' || typeof clock?.setInterval !== 'function'
    || typeof clock?.clearInterval !== 'function' || typeof onError !== 'function') {
    throw new TypeError('readEngine, openedAt, readBusy, onClose, clock and onError are required');
  }
  const visits = new Map();
  for (const row of initialVisits) {
    if (row && typeof row.origin === 'string' && Number.isFinite(row.firstVisitedAt)) visits.set(row.origin, row.firstVisitedAt);
  }
  let lastActivityAt = clock.now();
  let planIdle = override === 'keep' ? null : override; // the registry stores a pin as 'keep'
  let closed = false;
  let closing = false;
  let busyAtLastCheck = false;
  let timer = null;
  let errorCode;

  const limits = () => {
    const engine = readEngine() ?? {};
    return {
      idle: effectiveIdle({ sites: engine.sites, visitedOrigins: [...visits.keys()], defaultMs: engine.idleTimeoutMs ?? null, override: planIdle }),
      deadline: effectiveDeadline({ sites: engine.sites, visits: [...visits].map(([origin, firstVisitedAt]) => ({ origin, firstVisitedAt })),
        defaultMs: engine.closeAfterMs ?? null, openedAt }),
    };
  };
  const error = code => {
    errorCode = code;
    try { onError(Object.assign(new Error('identity idle monitor unavailable'), { code })); } catch { /* status remains safe */ }
  };
  const stopTimer = () => {
    if (timer !== null) { clock.clearInterval(timer); timer = null; }
  };
  const status = () => {
    let idle, deadline;
    try { ({ idle, deadline } = limits()); errorCode = undefined; }
    catch { error('identity_idle_config_invalid'); return { opened: new Date(openedAt).toISOString(), idle: { limit: 'unknown', source: 'unavailable', timeLeft: 'unknown', milliseconds: null }, deadline: { at: 'unknown', source: 'unavailable', timeLeft: 'unknown' }, lastActivityAt, closing, errorCode }; }
    const now = clock.now();
    const left = value => value === null ? null : Math.max(0, value - now);
    const idleLeft = idle.value === null ? null : Math.max(0, idle.value - Math.max(0, now - lastActivityAt));
    const deadlineLeft = deadline.value === null ? null : left(deadline.value);
    return {
      opened: new Date(openedAt).toISOString(), lastActivityAt,
      idle: { limit: durationWords(idle.value), source: idle.source, timeLeft: durationWords(idleLeft), milliseconds: idle.value },
      deadline: { at: deadline.value === null ? 'never' : new Date(deadline.value).toISOString(), source: deadline.source, timeLeft: durationWords(deadlineLeft) },
      closing, ...(errorCode ? { errorCode } : {}),
    };
  };
  const check = () => {
    if (closed || closing) return false;
    let idle, deadline;
    try { ({ idle, deadline } = limits()); errorCode = undefined; }
    catch { error('identity_idle_config_invalid'); return false; }
    const now = clock.now();
    const idleDue = idle.value !== null && now - lastActivityAt >= idle.value;
    const deadlineDue = deadline.value !== null && now >= deadline.value;
    const busy = readBusy();
    if (busy) { busyAtLastCheck = true; return false; }
    // A busy boundary is not activity itself, but it fences the browser until
    // the work ends. Start a fresh idle interval at the first poll that sees
    // the work released; otherwise a long download can be followed by an
    // immediate close using the stale pre-download timestamp.
    if (busyAtLastCheck) { busyAtLastCheck = false; lastActivityAt = now; return false; }
    if (!idleDue && !deadlineDue) return false;
    closing = true;
    stopTimer();
    // A close that failed is tried again after another idle period, never dropped and never repeated every poll.
    const failed = () => { closeFailed(); error('identity_idle_close_failed'); };
    try { Promise.resolve(onClose({ reason: deadlineDue ? 'deadline' : 'idle' })).catch(failed); }
    catch { failed(); }
    return true;
  };
  const start = () => {
    if (timer === null && !closed) { timer = clock.setInterval(check, pollMs); timer?.unref?.(); }
  };
  const touch = () => { if (!closed) { lastActivityAt = clock.now(); busyAtLastCheck = false; } };
  const visit = origin => {
    if (typeof origin !== 'string' || visits.has(origin)) return;
    visits.set(origin, clock.now());
  };
  // `undefined` clears the per-identity override, while null means keep open.
  const setIdle = value => { planIdle = value; touch(); return status(); };
  const stop = () => { closed = true; closing = true; stopTimer(); };
  const closeFailed = () => { if (!closed) { closing = false; lastActivityAt = clock.now(); start(); } };
  const closeSucceeded = () => { closed = true; closing = true; stopTimer(); };
  start();
  return { check, status, touch, visit, setIdle, stop, closeFailed, closeSucceeded, isClosing: () => closing, isClosed: () => closed };
}
