// Share only the exact finish operation's isolated facts with the existing
// held notice. Never reuse a prior command's snapshot. Both consumers retain
// custody of pending/possibly outstanding isolated reads; neither overlaps it.
const keys = ['taskEpoch', 'pageId', 'documentGeneration', 'committedDocumentId', 'navigationEpoch', 'pending', 'address'];
const stamp = value => value && Object.fromEntries(keys.map(key => [key, value[key]]));
const same = (a, b) => a && b && a.pending === false && b.pending === false
  && keys.every(key => a[key] !== null && a[key] !== undefined && a[key] === b[key]);
export function createFinalFinishRead({ read, binding, operation, clock = Date.now }) {
  const finishes = new WeakMap(), running = new Set();
  let blockedUntil = 0;
  const here = () => { try { return stamp(binding()); } catch { return null; } };
  const current = () => { try { const op = operation(); return op?.op === 'finish' ? op : null; } catch { return null; } };
  function start(input, op) {
    const ticket = { before: here(), after: null, promise: null };
    running.add(ticket);
    // This finish-only ticket also serves the final observer if the held
    // notice starts it first. Opt in once here, never issue a second read to
    // upgrade ordinary facts. Non-finish notice inputs pass through unchanged.
    const request = op ? { ...input, finishWitnesses: true } : input;
    ticket.promise = Promise.resolve().then(() => read(request)).then(facts => {
      ticket.after = here();
      if (!facts) blockedUntil = Math.max(blockedUntil, clock() + 8000);
      return facts;
    }, error => {
      blockedUntil = Math.max(blockedUntil, clock() + 8000);
      throw error;
    }).finally(() => running.delete(ticket));
    if (op) finishes.set(op, ticket);
    return ticket;
  }
  const noticeRead = input => running.size || clock() < blockedUntil
    ? Promise.resolve(null) : start(input, current()).promise;
  async function finishRead(input) {
    const op = current();
    if (!op || !Number.isFinite(input?.deadlineAtMs) || clock() >= input.deadlineAtMs) return null;
    let ticket = finishes.get(op);
    if (!ticket) {
      if (running.size || clock() < blockedUntil) return null;
      ticket = start(input, op);
    }
    let facts;
    try { facts = await ticket.promise; } catch { return null; }
    return clock() < input.deadlineAtMs && same(ticket.before, ticket.after) && same(ticket.after, here()) ? facts : null;
  }
  return { noticeRead, finishRead };
}
