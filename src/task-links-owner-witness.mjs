// Private host side channel. These objects never become owner admission facts.
const witnesses = new WeakMap();
const unknown = Object.freeze({ state: 'unknown', complete: false });
export function taskLinksOwnerWitness(owner) { return witnesses.get(owner) ?? unknown; }
export function carryTaskLinksOwnerWitness(from, to) {
  const witness = witnesses.get(from);
  if (witness && to) witnesses.set(to, witness);
  return to;
}
function validRow(row, index) {
  return row?.index === index && ['public', 'blocked', 'unknown'].includes(row.state)
    && typeof row.complete === 'boolean' && (row.state !== 'public' || row.complete === true)
    && Object.keys(row).length === 3;
}
export function takeTaskLinksOwnerEnvelope(owners, envelope, ticket, budget) {
  if (!ticket || !budget) return owners;
  const okay = budget.settle(ticket, envelope) && envelope?.version === 'task-links-privacy.v3'
    && envelope.kind === 'owners' && Array.isArray(envelope.rows)
    && envelope.rows.length <= 512 && envelope.rows.every((row, index) => validRow(row, index));
  if (!okay) budget.invalidate();
  for (const owner of owners ?? []) {
    const row = okay ? envelope.rows[owner.index] : null;
    witnesses.set(owner, row && validRow(row, owner.index) ? Object.freeze({ state: row.state, complete: row.complete }) : unknown);
  }
  return owners;
}
export function takeTaskLinksOwnerSnapshot(owners, snapshot, ticket, budget) {
  let envelope = null;
  try {
    const field = new Map(snapshot.value).get('privacy');
    if (field?.type === 'string' && field.value.length <= ticket.bytes) envelope = JSON.parse(field.value);
  } catch {}
  return takeTaskLinksOwnerEnvelope(owners, envelope, ticket, budget);
}
export function takeTaskLinksFallback(value, ticket, budget) {
  const facts = value?.facts;
  if (!facts || typeof facts !== 'object') { if (ticket) budget.settle(ticket, null); return null; }
  takeTaskLinksOwnerEnvelope([{ ...facts, index: 0 }], value.privacy, ticket, budget);
  const row = !budget.status().failed ? value.privacy?.rows?.[0] : null;
  witnesses.set(facts, validRow(row, 0) ? Object.freeze({ state: row.state, complete: row.complete }) : unknown);
  return facts;
}
