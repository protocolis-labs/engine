// Owner-local continuation lifetime, not an operation or verification authority.
// Only admitted native run starts call start(). The owner stages a restore
// closure after an actionable accepted finish, performs its ordinary reset,
// then arms the ticket. No task/page/proof data is serialized in the capsule.
// The closure must synchronously restore only fresh/open declarations and the
// original spent budget; its implementation belongs to the owner integration.
import { randomBytes } from 'node:crypto';

const identifier = value => typeof value === 'string' && /^[A-Za-z0-9_-]{1,128}$/u.test(value);
// Match the existing admitted consumer envelope; do not narrow its syntax to
// UUID/run-id syntax (native callers may use punctuation or spaces).
const consumer = value => typeof value === 'string' && value.trim().length > 0 && value.length <= 128;
const generation = value => identifier(value) || Number.isSafeInteger(value) && value >= 0;
const tokenOf = value => typeof value === 'string' && /^[a-f0-9]{64}$/u.test(value);
const instant = value => Number.isFinite(value) && value >= 0;

function readBinding(read) {
  try {
    const value = read();
    if (!value || !generation(value.ownerGeneration) || !Number.isSafeInteger(value.taskEpoch)
      || value.taskEpoch < 0 || !identifier(value.pageId) || value.pending !== false
      || typeof value.origin !== 'string') return null;
    const origin = new URL(value.origin);
    if (!['http:', 'https:'].includes(origin.protocol) || value.origin !== origin.origin) return null;
    return Object.freeze({ ownerGeneration: value.ownerGeneration, taskEpoch: value.taskEpoch,
      pageId: value.pageId, origin: origin.origin });
  } catch { return null; }
}
const same = (a, b, epochOffset = 0) => a && b && a.ownerGeneration === b.ownerGeneration
  && a.pageId === b.pageId && a.origin === b.origin && b.taskEpoch === a.taskEpoch + epochOffset;

export function createFinalFinishContinuations({ binding, clock = Date.now,
  nonce = () => randomBytes(32).toString('hex') } = {}) {
  let version = 0, run = null, staged = null, capsule = null, spent = false, closed = false, lastTime = null;
  const retire = () => { staged = null; capsule = null; };
  const now = () => {
    let value;
    try { value = clock(); } catch { retire(); return null; }
    if (!instant(value) || lastTime !== null && value < lastTime) { retire(); return null; }
    lastTime = value;
    return value;
  };
  const matchesRun = value => run && value?.runId === run.runId && value?.consumerId === run.consumerId;
  const reset = reason => {
    const previous = version++;
    capsule = null;
    // A silent first accepted finish cannot later acquire a reminder by
    // replaying this run's metadata on another finish.
    if (reason === 'accepted_finish') spent = true;
    // This is an internal reset reason, not caller-supplied wire metadata.
    // Exactly one accepted-finish reset may bridge the staged local ticket.
    if (reason === 'accepted_finish' && staged?.phase === 'staged' && staged.version === previous) {
      staged.phase = 'reset'; staged.version = version;
    } else staged = null;
  };

  return Object.freeze({
    start(runId, consumerId) {
      if (!identifier(runId) || !consumer(consumerId)) return false;
      // Advisory first-command retries cannot replenish a run's allowance.
      if (run?.runId === runId) return !closed && run.consumerId === consumerId;
      version++; retire(); spent = false; closed = false;
      run = Object.freeze({ runId, consumerId });
      return true;
    },

    stage({ runId, consumerId, deadlineAtMs, restore } = {}) {
      if (closed || !matchesRun({ runId, consumerId }) || spent || staged || capsule || typeof restore !== 'function') return null;
      const at = now(), before = readBinding(binding);
      if (at === null || !before || !instant(deadlineAtMs) || deadlineAtMs <= at) return null;
      // A failed arm/restore cannot buy another reminder within this run.
      spent = true;
      const ticket = Object.freeze({});
      staged = { ticket, phase: 'staged', version, before, restore,
        deadlineAtMs: Math.min(deadlineAtMs, at + 45_000) };
      return ticket;
    },

    reset,

    arm(ticket) {
      const held = staged, at = now();
      if (!held || held !== staged || held.ticket !== ticket || held.phase !== 'reset' || held.version !== version) return null;
      staged = null;
      const after = readBinding(binding);
      if (at === null || at >= held.deadlineAtMs || !same(held.before, after, 1)) return null;
      let token;
      try { token = nonce(); } catch { return null; }
      if (!tokenOf(token)) return null;
      capsule = { token, version, binding: after, restore: held.restore, restored: false,
        deadlineAtMs: held.deadlineAtMs };
      // This value is private transport metadata. It must never enter public
      // JSON, model text, task history or a retained diagnostic record.
      return Object.freeze({ token, runId: run.runId, expiresAtMs: held.deadlineAtMs });
    },

    admit({ runId, consumerId, token } = {}) {
      if (!matchesRun({ runId, consumerId }) || !tokenOf(token) || capsule?.token !== token) return false;
      const held = capsule, at = now(), current = readBinding(binding);
      if (held !== capsule || at === null || at >= held.deadlineAtMs || held.version !== version
        || !same(held.binding, current)) { retire(); return false; }
      if (held.restored) return true;
      // Retire the callable before invoking it: throws, reentry, or an
      // interrupted restore cannot retry it or replenish spent call budget.
      const restore = held.restore;
      held.restore = null;
      if (typeof restore !== 'function') return false;
      let restored;
      try { restored = restore(); } catch { retire(); return false; }
      // An asynchronous callback is a contract violation, not restoration.
      // Drain its rejection without treating settlement as permission to retry.
      if (restored !== true) { Promise.resolve(restored).catch(() => {}); retire(); return false; }
      const ended = now();
      if (held !== capsule || held.version !== version || ended === null
        || ended >= held.deadlineAtMs || !same(held.binding, readBinding(binding))) {
        retire(); return false;
      }
      held.restored = true;
      return true;
    },

    close() { version++; retire(); closed = true; },
  });
}
