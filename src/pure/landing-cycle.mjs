// M3 (screen 1, run 92625), narrowed by main's ruling (16 Nov 18:20Z): the gears' A, B, A, B cycle is a cycle of (ACTION, LANDING)
// pairs: the same act as before brought the run back to the same address, twice round. 'The same action' = the same op, on the same
// target, with the same VALUE; value equality folds case and spacing ONLY, nothing looser. (A quick-view button that writes the same
// fragment for two DIFFERENT items is two different targets: no cycle.) 'The same address' is the page URL as the drive holds it,
// fragment included. The run's starting address has no act: as the first of the four it is not compared (a loop that started on A closes at its third act, as before).
const fold = text => (typeof text === 'string' ? text.replace(/\s+/gu, ' ').trim().toLowerCase() : null);
export const actionKey = decision => JSON.stringify([decision?.op ?? null, decision?.target ?? null, fold(decision?.text)]);
// landings: [{ url, key }] in order, key null for the starting address. True when the last four close A, B, A, B and
// the act that reached each address is the same both times.
export function closesCycle(landings) {
  if (!Array.isArray(landings) || landings.length < 4) return false;
  const [a, b, c, e] = landings.slice(-4);
  return a.url === c.url && b.url === e.url && a.url !== b.url && b.key !== null && c.key !== null && b.key === e.key && (a.key === null || a.key === c.key);
}
// WAYBACKLEFT0104 (correction round, 17 Nov 2026): the engine's own line for a way-back step it did not send because its link
// leads to an address the run already left. Fixed words and that address (the agent stood on it itself: nothing new is
// shown), cut at 300 characters. The drive puts it on its line route once per drive; the way back hands it to the agent.
const LEFT_ADDRESS_OPENING = "APC did not send a lower gear's next step: it would have returned to ";
export const leftAddressLine = address => `${LEFT_ADDRESS_OPENING}${address.length > 300 ? `${address.slice(0, 300)}…` : address}, an address this run was on and left. If the task needs that page again, go there yourself.`;
export const isLeftAddressLine = line => typeof line === 'string' && line.startsWith(LEFT_ADDRESS_OPENING);
