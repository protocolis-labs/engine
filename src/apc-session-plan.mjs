// Session-local plan persistence and a clock-driven deadline monitor. Browsing
// history is memory-only. Tests inject both now() and the timer through clock.
import { readFileSync, mkdirSync } from 'node:fs';
import path from 'node:path';
import { writeStateAtomic } from './browser-kernel-state-store.mjs';
import { changeSessionPlan, effectiveIdle, effectiveDeadline, durationWords, MAX_SESSION_DURATION_MS } from './pure/session-life.mjs';
export const sessionLifeClock = { now: Date.now, setInterval: (fn, ms) => setInterval(fn, ms), clearInterval: id => clearInterval(id) };
export function createSessionPlan({ directory, readEngine, openedAt: sessionOpenedAt, clock = sessionLifeClock, isBusy = () => false,
  hasLease = () => false, idleStatus = () => ({}), onDeadline = () => {}, journal = () => {}, pollMs = 1000 }) {
  const openedAt = sessionOpenedAt ?? clock.now(), visits = new Map(), file = path.join(directory, 'plan.json');
  let plan = {}, timer, closed = false;
  try {
    plan = JSON.parse(readFileSync(file, 'utf8'));
    if (!plan || typeof plan !== 'object' || Array.isArray(plan) || Object.keys(plan).some(key => !['closeAt', 'idle'].includes(key))
      || (Object.hasOwn(plan, 'closeAt') && plan.closeAt !== null && (!Number.isSafeInteger(plan.closeAt) || plan.closeAt < 0))
      || (Object.hasOwn(plan, 'idle') && plan.idle !== null && (!Number.isSafeInteger(plan.idle) || plan.idle < 60000 || plan.idle > MAX_SESSION_DURATION_MS))) throw new Error('invalid session plan');
  } catch (error) { if (error.code !== 'ENOENT') throw Object.assign(new Error('session plan invalid; bytes preserved'), { code: 'session_plan_invalid' }); }
  const limits = () => {
    const engine = readEngine();
    return { idle: effectiveIdle({ sites: engine.sites, visitedOrigins: [...visits.keys()], defaultMs: engine.idleTimeoutMs, override: plan.idle }),
      deadline: effectiveDeadline({ sites: engine.sites, visits: [...visits].map(([origin, firstVisitedAt]) => ({ origin, firstVisitedAt })),
        defaultMs: engine.closeAfterMs ?? null, openedAt, closeAt: plan.closeAt }) };
  };
  const stop = () => { closed = true; if (timer !== undefined) clock.clearInterval(timer); };
  const check = () => {
    if (closed) return false;
    let deadline;
    try { deadline = limits().deadline; } catch { return false; }
    if (deadline.value === null || clock.now() < deadline.value || isBusy()) return false;
    stop(); journal('session.deadlineClose', { ok: true, deadline: new Date(deadline.value).toISOString(), source: deadline.source });
    Promise.resolve().then(onDeadline).catch(() => journal('session.deadlineCloseError', { code: 'session_close_failed' }));
    return true;
  };
  const status = () => {
    const { idle, deadline } = limits(), idleState = idleStatus();
    // Time left is said to the minute above an hour and to the second below it; limits stay exact.
    const roundLeft = ms => ms === null ? null : ms >= 3_600_000 ? Math.floor(ms / 60_000) * 60_000 : Math.round(ms / 1000) * 1000;
    const remainingIdle = idle.value === null ? null : roundLeft(Math.max(0, idle.value - Math.max(0, clock.now() - (idleState.lastActivityAt ?? openedAt))));
    const remainingDeadline = deadline.value === null ? null : roundLeft(Math.max(0, deadline.value - clock.now()));
    return { ok: true, opened: new Date(openedAt).toISOString(),
      idle: { limit: durationWords(idle.value), source: idle.source, timeLeft: durationWords(remainingIdle), milliseconds: idle.value },
      deadline: { at: deadline.value === null ? 'never' : new Date(deadline.value).toISOString(), source: deadline.source, timeLeft: durationWords(remainingDeadline) },
      leased: hasLease() };
  };
  const start = () => { if (timer === undefined) { timer = clock.setInterval(check, pollMs); timer?.unref?.(); } };
  return {
    visit(url) { try { const parsed = new URL(url); if (/^https?:$/u.test(parsed.protocol) && !visits.has(parsed.origin)) visits.set(parsed.origin, clock.now()); } catch {} },
    idleLimit: () => limits().idle.value, check, stop, status, start, isClosed: () => closed,
    command(command) {
      try {
        const next = changeSessionPlan(plan, command, { now: clock.now() });
        if (JSON.stringify(next) !== JSON.stringify(plan)) {
          mkdirSync(directory, { recursive: true, mode: 0o700 });
          writeStateAtomic(file, `${JSON.stringify(next)}\n`, { mode: 0o600 }); plan = next;
        }
        return status();
      } catch (error) { return { ok: false, code: 'settings_invalid', error: error.message }; }
    },
  };
}
