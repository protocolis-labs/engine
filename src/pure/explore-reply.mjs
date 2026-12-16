// EXPLORE29 fix round 1 (30 Oct 2026, pair; Sol 8): the explore reply's closed vocabulary. The owner applies it after
// every enrichment of the answer (its op-end path), so nothing a wrapper adds — a dialog's message, a window's
// title, an offer — reaches the agent as words: the counts, the listing's own names, the closed tokens; an
// incidental dialog or window becomes a count. Plain JSON in and out; JS today, Rust later.
export const EXPLORE_KINDS = Object.freeze(['disclosure', 'tab', 'hover', 'field']);
export const EXPLORE_ENDS = Object.freeze(['navigated', 'dialog', 'wall', 'deadline']);
// EXPLORE29 fix round 10: the gate port's own verdict (its readSurface reply, read and never acted on) as the arm's
// end token: 'wall' when the port says the page is walled — the arm leaves such a page exactly as it is — else
// null. Only the port's boolean decides; a reply without it is no verdict. Plain JSON in, a token out.
export function exploreGateEnd(surface) {
  return surface !== null && typeof surface === 'object' && surface.walled === true ? 'wall' : null;
}
const NAME_LENGTH = 128;
const count = value => (Number.isSafeInteger(value) && value >= 0 ? value : 0);
const perKind = value => Object.fromEntries(EXPLORE_KINDS.map(kind => [kind, count(value?.[kind])]));
const flag = value => (typeof value === 'boolean' ? value : null);
function entryOf(entry) {
  if (!entry || typeof entry !== 'object' || !EXPLORE_KINDS.includes(entry.kind) || typeof entry.name !== 'string' || entry.name.length === 0) return null;
  return {
    kind: entry.kind, name: entry.name.slice(0, NAME_LENGTH), read: entry.read === true, undone: flag(entry.undone),
    ...(entry.missed === true ? { missed: true } : {}),
    ...(entry.kind === 'tab' && entry.route === true ? { route: true } : {}),
    ...(entry.kind === 'hover' && typeof entry.revealed === 'boolean' ? { revealed: entry.revealed } : {}),
    ...(entry.kind === 'field' ? { required: entry.required === true, invalid: entry.invalid === true, bounded: entry.bounded === true } : {}),
  };
}
// What the page did beside the exploration, as counts: the dialogs the owner answered, the windows it saw open.
const incidental = reply => ({
  ...(Array.isArray(reply.dialogs) && reply.dialogs.length > 0 ? { dialogs: Math.min(reply.dialogs.length, 9_999) } : {}),
  ...(Array.isArray(reply.opened) && reply.opened.length > 0 ? { opened: Math.min(reply.opened.length, 9_999) } : {}),
});
/** The reply held to its vocabulary: an answer's counts, names and tokens; a refusal's code and its own words. */
export function exploreReplyShape(reply) {
  if (!reply || typeof reply !== 'object') return reply;
  if (reply.ok !== true) {
    return { ok: false, ...(typeof reply.code === 'string' ? { code: reply.code.slice(0, 64) } : {}),
      ...(typeof reply.error === 'string' ? { error: reply.error.slice(0, 300) } : {}),
      ...(typeof reply.next === 'string' ? { next: reply.next.slice(0, 300) } : {}), ...incidental(reply) };
  }
  return {
    ok: true, tried: perKind(reply.tried), read: perKind(reply.read), unreadable: count(reply.unreadable), missed: count(reply.missed),
    undone: count(reply.undone), notUndone: count(reply.notUndone), timeMs: count(reply.timeMs),
    explored: (Array.isArray(reply.explored) ? reply.explored : []).slice(0, 64).map(entryOf).filter(entry => entry !== null),
    ...(reply.partial === true ? { partial: true } : {}),
    ...(EXPLORE_ENDS.includes(reply.ended) ? { ended: reply.ended } : {}),
    ...incidental(reply),
  };
}
