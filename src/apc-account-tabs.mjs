import { randomUUID } from 'node:crypto';

// Reuse the signed-in context and discoverable site, NEVER a former holder's
// document, sessionStorage, form, opener or history. Idle slots have no page.
// Content reads answer with what the document shows, so a document change while one is pending withholds its
// answer. An action's receipt (a gesture, a navigation, a settle) may land a new document within the origin.
const STRICT_READS = new Set(['text', 'find', 'describe', 'waitFor', 'status']);
export function createAccountTabs({ now = Date.now, idleMs, fail, sessionKey, log = () => {}, onActivity = () => {}, closeTimeoutMs = 30_000 }) {
  const slots = new Set(), pages = new WeakSet(), unclosed = new Map(), finished = new Map(); // token → a retired slot whose page is not closed yet / a tab whose page is confirmed closed
  const here = page => { try { return new URL(page.url()).origin; } catch { return null; } };
  // A tab's first page is blank; it carries no document, so it is not a foreign commit.
  const foreign = (page, origin) => { const where = here(page); return where !== null && where !== 'null' && where !== origin; };
  const shut = page => !page || page.isClosed();
  // Close a page under a bound: { ok } only once it is confirmed closed, else { ok: false, error }.
  function closePage(page) {
    if (shut(page)) return Promise.resolve({ ok: true });
    let timer;
    const bound = new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error(`the page did not close within ${closeTimeoutMs} ms`)), closeTimeoutMs);
      timer.unref?.();
    });
    return Promise.race([(async () => page.close())(), bound])
      .then(() => { if (!shut(page)) throw new Error('the page is still open after close'); })
      .then(() => ({ ok: true }), error => ({ ok: false, error }))
      .then(result => { clearTimeout(timer); return result; });
  }
  const notClosed = (id, result) => {
    if (result.ok) return result;
    try { log(`IDENTITY ${id} account tab page not closed (${`${result.error?.message ?? result.error}`.slice(0, 120)})`); } catch { /* never fails an op */ }
    return result;
  };
  // A page no grant owns any more (one that arrived after its claim was revoked, a popup the tab opened).
  const abandon = (page, id) => { void closePage(page).then(result => notClosed(id, result)); };
  // A retired grant's page. The grant is already gone; only the page remains. One that will not close stays
  // recorded by its token: its holder's `close` retries it.
  function dispose(slot) {
    const page = slot.page;
    if (shut(page)) return Promise.resolve({ ok: true });
    if (slot.disposal && !slot.closeError) return slot.disposal;
    slot.closeError = null; slot.disposal = null; // a retry is a fresh attempt
    unclosed.set(slot.token, slot);
    slot.disposal = closePage(page).then(result => {
      if (notClosed(slot.id, result).ok) unclosed.delete(slot.token); else slot.closeError = result.error;
      return result;
    });
    return slot.disposal;
  }
  function retire(slot, reason = 'identity_tab_unavailable', keepSite = false) {
    clearTimeout(slot.timer);
    slots.delete(slot);
    slot.reason ??= reason;
    if (keepSite) slots.add({ entry: slot.entry, id: slot.id, origin: slot.origin, idle: true });
    void dispose(slot);
  }
  // The one finalization of a tab its holder was closing whose page is confirmed closed: it leaves the list (its site
  // freed if its holder was releasing it) and is remembered by token, so its holder's close answers closed rather than
  // absent. Idempotent, and shared by the driver's close event, the holder's reply or retry, and a claimant that finds
  // the page shut: none of them frees the site twice or brings back a slot that expiry or revocation already removed.
  function complete(slot) {
    unclosed.delete(slot.token);
    if (slots.delete(slot) && slot.release) slots.add({ entry: slot.entry, id: slot.id, origin: slot.origin, idle: true });
    finished.set(slot.token, slot);
    if (finished.size > 64) finished.delete(finished.keys().next().value);
    return { ok: true, ...(slot.release ? { released: true } : { closed: true }), identityId: slot.id };
  }
  function expire(slot) {
    if (slot.reason || slot.idle || slot.busy) return;
    if (slot.until <= now()) retire(slot, undefined, true);
  }
  function rows(entry) {
    for (const slot of slots) if (slot.entry === entry) { if (slot.closing && shut(slot.page)) complete(slot); else expire(slot); }
    return [...slots].filter(slot => slot.entry === entry);
  }
  const summary = slot => ({ origin: slot.origin, state: slot.idle ? 'available' : slot.closing ? 'closing' : slot.busy ? 'busy' : 'claimed',
    ...(!slot.idle && !slot.busy && !slot.closing ? { expiresAt: new Date(slot.until).toISOString() } : {}) });
  const list = (entry, id) => rows(entry).filter(slot => slot.id === id).map(summary);
  // A closing tab is no grant: it holds nothing, and neither blocks the account's close nor a sign-in's popup.
  const has = entry => rows(entry).some(slot => !slot.idle && !slot.closing);
  const guard = entry => { if (has(entry)) fail('identity_tabs_busy', 'release the active tab claims first'); };
  function revoke(entry) {
    for (const slot of rows(entry)) retire(slot, 'identity_tab_account_changed');
  }
  const unavailable = () => fail('identity_tab_unavailable', 'this tab claim is absent, expired or held by another session; claim again');
  const interrupted = slot => fail(slot.reason, 'the account or document changed; result withheld, verify the outcome before repeating any action');

  async function bind(slot) {
    const page = await slot.entry.context.newPage();
    if (slot.reason) { abandon(page, slot.id); return interrupted(slot); }
    slot.page = page;
    pages.add(page);
    // A page closed by another hand. A grant still held retires; a tab its holder was closing, or whose close failed and
    // was left for its holder to retry, is finalized for that retry; a grant that expired or was revoked and whose page
    // closed normally leaves nothing.
    page.once('close', () => { if (!slot.reason) retire(slot); else if (slot.closing || slot.closeError) complete(slot); });
    page.on('popup', child => { pages.add(child); abandon(child, slot.id); });
    // Block off-site navigations before delivery. Redirects can bypass route(),
    // so also retire immediately at a foreign commit (including a round trip).
    // A content read pending across any commit answers nothing: its document is gone.
    page.on('framenavigated', frame => {
      if (slot.reason || frame !== page.mainFrame()) return;
      if (foreign(page, slot.origin)) retire(slot, 'identity_tab_origin_changed');
      else if (slot.busy && !slot.navigating) retire(slot, 'identity_tab_document_changed');
    });
    await page.route('**/*', async route => {
      const request = route.request();
      if (request.isNavigationRequest() && here(request) !== slot.origin) {
        let main = true;
        try { main = request.frame() === page.mainFrame(); } catch { /* fail closed */ }
        if (main && !slot.reason) retire(slot, 'identity_tab_origin_changed');
        return route.abort().catch(() => {});
      }
      return route.continue().catch(() => {});
    });
  }

  async function finish(slot) {
    const disposed = await dispose(slot);
    if (!disposed.ok) fail('identity_tab_close_failed',
      `the tab's page did not close (${`${disposed.error?.message ?? disposed.error}`.slice(0, 120)}); it is still listed, close again with this tabId`);
    return complete(slot);
  }

  async function use(entry, command, origin, work) {
    const { identityId: id, tabOwner: owner, tabId, action } = command;
    if (!entry || !owner || typeof owner !== 'string') return unavailable();
    let held = rows(entry);
    const claim = action === 'claim';
    let slot;
    if (claim) {
      if (!origin || tabId !== undefined) return unavailable();
      // A site whose earlier tabs are still closing is not reassigned until every one of their pages has closed.
      // Rechecked after each wait: another holder may have begun a close meanwhile. Other sites are not waited on.
      for (;;) {
        const closing = held.filter(s => s.closing && s.id === id && s.origin === origin);
        if (!closing.length) break;
        // Each turn waits only for genuinely new work (a page still open) or fails; a page confirmed closed by
        // another hand is finalized by rows() below, so the loop can never turn on settled work alone.
        const open = closing.filter(s => !shut(s.page));
        if (open.length) await Promise.all(open.map(s => s.disposal));
        if (closing.some(s => !shut(s.page))) fail('identity_tab_busy', 'a tab on this site has not closed yet; claim again once it has');
        held = rows(entry);
      }
      const reusable = held.find(s => s.idle && s.id === id && s.origin === origin);
      if (reusable) slots.delete(reusable);
      else if (held.length >= 24) {
        const idle = held.find(s => s.idle);
        if (!idle) fail('identity_tab_limit', 'all account tab slots are in use');
        slots.delete(idle);
      }
      // Reserve synchronously, before even the first await of newPage().
      slot = { entry, id, origin, owner, token: randomUUID(), busy: true };
      slots.add(slot);
      onActivity(id);
    } else {
      slot = held.find(s => !s.idle && s.id === id && s.owner === owner && s.token === tabId);
      if (!slot) {
        // A tab no longer listed: one whose grant retired (expired, revoked) while its page did not close, or one whose
        // page has closed since. Only its holder's close is answered: the former retries, the latter confirms.
        const left = unclosed.get(tabId) ?? finished.get(tabId);
        if (!left || left.owner !== owner || left.id !== id || action !== 'close') return unavailable();
        return shut(left.page) ? complete(left) : finish(left);
      }
      if (slot.closing && action !== 'close') return unavailable();
      if (slot.busy) fail('identity_tab_busy', 'this tab is working');
      if (action === 'release' || action === 'close') {
        // The grant dies now; the tab stays listed as closing until its page is confirmed closed, and the site is
        // not handed on before that. The answer waits for the page and says so when it did not close.
        if (!slot.closing) { slot.closing = true; slot.release = action === 'release'; slot.reason ??= 'identity_tab_unavailable'; clearTimeout(slot.timer); }
        return finish(slot);
      }
      if (origin && origin !== slot.origin) fail('identity_tab_origin_changed', 'navigate only within the claimed origin');
    }
    let interval = 300_000;
    try { interval = idleMs(); } catch { /* settings unavailable: use the default */ }
    slot.busy = true;
    slot.navigating = claim || !STRICT_READS.has(action);
    try {
      if (claim) await bind(slot);
      if (slot.reason) return interrupted(slot);
      if (!claim && foreign(slot.page, slot.origin)) retire(slot, 'identity_tab_origin_changed');
      if (!claim && sessionKey && await sessionKey(entry, id, slot.origin) !== slot.key) revoke(entry);
      if (slot.reason) return interrupted(slot);
      if (action === 'status') return { ok: true, identityId: id, tabId, ...summary({ ...slot, busy: false }) };
      onActivity(id);
      const answer = await work(slot.page);
      if (slot.reason) return interrupted(slot);
      const key = await sessionKey?.(entry, id, slot.origin);
      if (!claim && key !== slot.key) revoke(entry);
      if (foreign(slot.page, slot.origin) && !slot.reason) retire(slot, 'identity_tab_origin_changed');
      if (slot.reason) return interrupted(slot);
      slot.key = key;
      slot.until = now() + interval;
      clearTimeout(slot.timer);
      slot.timer = setTimeout(() => expire(slot), interval);
      slot.timer.unref?.();
      return { ...answer, identityId: id, tabId: slot.token, origin: slot.origin,
        state: 'claimed', expiresAt: new Date(slot.until).toISOString() };
    } catch (error) {
      if (slot.reason) return interrupted(slot);
      if (claim) retire(slot);
      throw error;
    } finally {
      slot.busy = false;
      slot.navigating = false;
      expire(slot);
    }
  }
  return { use, list, guard, revoke, has, owns: page => pages.has(page) };
}
