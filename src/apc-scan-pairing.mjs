// One logical drive and its current warm owner. The CLI observes replies in wire order;
// a direct fast-drive caller observes the same replies itself.
const validId = id => typeof id === 'string' && id.trim().length > 0;
const completeSession = session => validId(session?.id) && Number.isSafeInteger(session.generation) && session.generation > 0
  && Number.isSafeInteger(session.pid) && session.pid > 0;
const sameSession = (a, b) => a.id === b.id && a.generation === b.generation && a.pid === b.pid;

export function createScanPairing() {
  let session = null, owner = { tagged: false };
  const looks = new WeakMap(), settlements = new WeakMap();

  function observe(replies) {
    for (const reply of replies ?? []) {
      if (!reply || typeof reply !== 'object') continue;
      const next = reply.session;
      const identified = completeSession(next);
      const different = identified && session !== null && !sameSession(next, session);
      if (reply.ok === true && identified) {
        if (different) owner = { tagged: false, replaced: true };
        session = next;
      }
      // A failed operation can carry the previous scan. Its conflicting identity rules out the
      // current owner, but only a successful reply establishes a replacement owner.
      const source = different && reply.ok !== true ? null : owner;
      // The first op can return a settlement for an earlier look and keep a new look of its own.
      // Remember the protocol in effect when each settlement arrived, before observing the new look.
      const settled = reply.scanAfterLook;
      if (settled && typeof settled === 'object') {
        if (source && validId(settled.keptId)) source.tagged = true;
        settlements.set(settled, { owner: source, required: source?.tagged });
      }
      if (reply.scanAfterKept === true) {
        if (source && validId(reply.scanAfterId)) source.tagged = true;
        looks.set(reply, { owner: source, id: reply.scanAfterId });
      }
    }
  }

  function matches(look, settled) {
    const receipt = settlements.get(settled);
    if (!look || !receipt || look.owner !== owner || receipt.owner !== owner) return false;
    // A dropped settlement contributes neither pieces nor offers, regardless of its other fields.
    if (settled.dropped === true && (settled.offers || settled.pieces)) return false;
    if (look.id === undefined && settled.keptId === undefined) return !receipt.required;
    return validId(look.id) && look.id === settled.keptId;
  }

  function look(reply) {
    if (reply?.scanAfterKept !== true) return undefined;
    const observed = looks.get(reply);
    if (observed) return observed;
    // An already-armed caller can supply the original describe as {reply}, without the private pairing handle.
    // Never re-establish an earlier owner from that saved reply.
    if (completeSession(reply.session)) {
      if (session && !sameSession(reply.session, session)) return undefined;
      session ??= reply.session;
    } else if (owner.replaced) return undefined;
    if (validId(reply.scanAfterId)) owner.tagged = true;
    return { owner, id: reply.scanAfterId };
  }

  return { observe, look, matches };
}
