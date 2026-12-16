// One ledger per describe operation, shared by owners, documents and regathers.
// These are cooperative work ceilings, never a synchronous interruption claim.
export const TASK_LINKS_BUDGET = Object.freeze({ count: 10000, visits: 96000, chars: 2097152,
  bytes: 1048576, milliseconds: 160 });
export const TASK_LINKS_SLICE = Object.freeze({ count: 1400, visits: 24000, chars: 524288,
  bytes: 262144, milliseconds: 40 });
const dimensions = Object.keys(TASK_LINKS_BUDGET);
export function createTaskLinksBudget(until = Infinity, limits = TASK_LINKS_BUDGET, clock = Date.now) {
  const spent = Object.fromEntries(dimensions.map(key => [key, 0]));
  const outstanding = { ...spent }, observed = { ...spent }, overruns = { ...spent }, active = new Set();
  let failed = false;
  const invalidate = () => { failed = true; };
  const reserve = (requested = TASK_LINKS_SLICE) => {
    if (failed || clock() >= until) { invalidate(); return null; }
    const allowance = {};
    for (const key of dimensions) {
      const free = limits[key] - spent[key] - outstanding[key];
      allowance[key] = Math.min(requested[key], free);
      if (!Number.isFinite(allowance[key]) || allowance[key] <= 0) { invalidate(); return null; }
    }
    allowance.until = until;
    const ticket = Object.freeze(allowance);
    active.add(ticket);
    for (const key of dimensions) outstanding[key] += ticket[key];
    return ticket;
  };
  const settle = (ticket, envelope) => {
    if (!active.delete(ticket)) { invalidate(); return false; }
    const usage = envelope?.usage;
    let bytes;
    try { bytes = Buffer.byteLength(JSON.stringify(envelope)); } catch { bytes = Infinity; }
    for (const key of dimensions) {
      outstanding[key] -= ticket[key];
      const actual = key === 'bytes' ? bytes : usage?.[key];
      if (!Number.isFinite(actual) || actual < 0 || actual > ticket[key]) invalidate();
      // Debit no more than the reservation. Cooperative overrun is retained
      // separately, never hidden as successful work or available credit.
      const measured = Number.isFinite(actual) && actual >= 0 ? actual : ticket[key];
      observed[key] += measured;
      overruns[key] += Math.max(0, measured - ticket[key]);
      spent[key] += Math.min(measured, ticket[key]);
      if (spent[key] + outstanding[key] > limits[key]) invalidate();
    }
    if (usage?.bytes !== bytes || envelope?.complete !== true || clock() >= until) invalidate();
    return !failed;
  };
  return Object.freeze({ reserve, settle, invalidate,
    valid: () => !failed && active.size === 0 && clock() < until,
    status: () => ({ failed, spent: { ...spent }, observed: { ...observed }, overruns: { ...overruns }, outstanding: { ...outstanding }, pending: active.size }) });
}
