// PASSKEYCAPTURE0108 (owner, 28 Nov 2026; design: Project Support/.../engine-0105-2026-11-17/PASSKEY-CAPTURE-0108-DESIGN.md,
// its REVISION section and PASSKEY-CAPTURE-0109-VERDICT.md B1-B8): with broker.passkeyCapture "automatic", when a page
// OFFERS to add a passkey, the broker's own registration is started by itself, exactly as if an agent had sent
// brokerPasskey {action:"register"}: the same register, the same transfer gate. Nothing here presses the site's button,
// opens a site's settings, or holds a key; it decides WHETHER to start, and says what happened.
//
// It starts only when all of these hold (else the reply says why, once, and nothing is armed):
//   - the broker itself signed in on this site, in this lane (the runtime page, or that account's page), in this session,
//     from the ONE login saved for the site: the owner's own record of its fill, never an agent's word (B1); a password
//     form the broker did not fill, submitted on the site since, ends that record;
//   - the page's host is the login's own saved host, or one that sign-in was filled on or landed on (B2);
//   - that login holds no APC Passkey field at all (B3; register refuses it as well);
//   - no window is armed and no record waits to be saved (B4);
//   - it was not tried for this site and login in this session already (B5): one attempt, one pending item, and a
//     person's "no" holds until the next session.
// The reply waits for it only within the passkey step's own time (B6); one it gave up on is never armed afterwards.
import { brokerSite } from './apc-broker-site.mjs';

// The ops that act on a page (a press that can send a form): what happens on a password form through one of them is a
// sign-in this record did not make, unless it is the very document the broker filled.
// The ops that act on a page (a press that can send a form). Decorated ones are judged by the page the last reply read;
// the others (`acted`) end a sign-in record unless they are its own sign-in act.
export const CAPTURE_ACTING_OPS = Object.freeze(new Set(['clickPhrase', 'submit', 'press', 'advance', 'click']));
export const CAPTURE_UNDECORATED_ACTS = Object.freeze(new Set(['dispatch', 'eval', 'runFlow', 'identityLogin', 'identityPage', 'signIn',
  'brokerHeadlessLogin', ...CAPTURE_ACTING_OPS]));
// Below this much time left in a reply, nothing is started and nothing is used up: the next reply tries.
export const CAPTURE_FLOOR_MS = 300;
const TIMEOUT = Symbol('capture.timeout');

export function createPasskeyCapture({ clock = Date.now } = {}) {
  // `${lane}|${site}` -> { entryId, hosts: Set, docKey, signedIn (its own sign-in act was made) }
  const signIns = new Map();
  // lane -> { doc, site, password: true | false | null (not known) }: the page the last reply of that lane read
  const pages = new Map();
  const attempts = new Map();  // `${lane}|${site}|${entryId}` -> the fields a pending attempt keeps saying, or null (used)
  const hinted = new Set();    // `${lane}|${site}`: why nothing started was said already
  const siteOf = origin => { try { return brokerSite(origin) ?? null; } catch { return null; } };
  const hostOf = origin => { try { return new URL(origin).hostname || null; } catch { return null; } };
  const inLane = lane => [...signIns.entries()].filter(([key]) => key.startsWith(`${lane}|`));

  // The broker filled a login's password on this page: its own sign-in (the latest one on a site is the one that counts).
  // (`docKey`: the page filled, when the fill can name it; an account page's fill cannot, and the page its lane last showed
  // stands for it. `at`: when the record was made, so an op that made it itself (signIn) can count as its sign-in act.)
  function noteBrokerSignIn({ lane, origin, entryId, docKey = null }) {
    const site = siteOf(origin), host = hostOf(origin);
    if (site === null || host === null || typeof entryId !== 'string' || entryId === '') return;
    signIns.set(`${lane}|${site}`, { entryId, hosts: new Set([host]), docKey: docKey ?? pages.get(lane)?.doc ?? null, signedIn: false, at: clock() });
  }
  // Whether a sign-in is on record in this lane (only then is a page asked whether a password box is shown).
  const watching = lane => inLane(lane).length > 0;
  const loginForOrigin = (origin, lane = 'page') => {
    const site = siteOf(origin); if (site === null) return null;
    const row = signIns.get(`${lane}|${site}`); return row?.entryId ?? null;
  };
  // A person at a visible window of this lane: what they do there cannot be seen, so the lane's records end.
  const forgetLane = lane => { for (const [key] of inLane(lane)) signIns.delete(key); };

  // ONE rule for every act in a lane (fail closed): a record survives an act only when that act is its own sign-in act
  // (the first act after the fill, on the page the broker filled), or when the page acted on was positively seen as a
  // page of another site, or of this site with no password box, and the act did not take the lane to another site. Not
  // known means it ends. An account page's record survives its sign-in act only: its reads cannot see a password box.
  function judge(lane, before, after, { undecorated = false, ownSince = null } = {}) {
    for (const [key, record] of inLane(lane)) {
      // (the record the op itself just made and counted as its own sign-in act is not judged by that same op)
      if (Number.isFinite(ownSince) && record.at >= ownSince) continue;
      const site = key.slice(lane.length + 1);
      if (!record.signedIn) {
        // (the sign-in act is an act on the very page filled: not known which page that was, or another page, ends it)
        const onFilled = Boolean(before) && record.docKey !== null && before.doc === record.docKey;
        if (!onFilled) { signIns.delete(key); continue; }
        record.signedIn = true;
        // (where the sign-in landed is the login's host too, but only when the filled page was seen showing its password box)
        if (before?.password === true && after && siteOf(after.origin) === site) { const landed = hostOf(after.origin); if (landed) record.hosts.add(landed); }
        continue;
      }
      if (undecorated || lane.startsWith('identity:') || !before || before.password === null || before.site === null) { signIns.delete(key); continue; }
      // (an act whose landing was not read is not known: it ends the record; so does an act on another site's page that
      // lands on this site)
      if (after === null) { signIns.delete(key); continue; }
      if (before.site !== site) { if (siteOf(after.origin) === site) signIns.delete(key); continue; }
      if (before.password !== false || siteOf(after.origin) !== site) signIns.delete(key);
    }
  }
  // After a decorated page op: `page` is { origin, passwordShown } of the page now, or null (not known).
  function observe({ lane, op, docKey, page }) {
    if (CAPTURE_ACTING_OPS.has(op)) judge(lane, pages.get(lane) ?? null, page ?? null);
    // (before its sign-in act, a record lives on the page filled only: the lane showing another page ends it)
    else for (const [key, record] of inLane(lane)) if (!record.signedIn && record.docKey !== docKey) signIns.delete(key);
    pages.set(lane, { doc: docKey, site: siteOf(page?.origin), password: page ? page.passwordShown === true : null });
  }
  // After an op that acts on a page and was not decorated (or whose decorate had no time): its page is not known.
  // `ownSince`: the op began then and makes its own sign-in (signIn): a record it made itself is its own sign-in act,
  // whatever page its password went into (an identifier-first login fills it on a second page).
  // The op that makes its own sign-in (signIn) says so once its fill is done, whichever path its reply takes: a record
  // it made itself is its sign-in act, whatever page its password went into (a reply that had time to look at its
  // page never called acted(), so the lane's next page ended the record and the owner no longer knew the login).
  function ownSignIn({ lane, ownSince = null }) {
    if (Number.isFinite(ownSince)) for (const [, record] of inLane(lane)) if (!record.signedIn && record.at >= ownSince) record.signedIn = true;
  }
  function acted({ lane, ownSince = null }) {
    ownSignIn({ lane, ownSince });
    judge(lane, pages.get(lane) ?? null, null, { undecorated: true, ownSince });
    pages.set(lane, { doc: undefined, site: null, password: null });
  }

  // The offer. `status()`: the broker's status for this lane's page; `register({ entryId, abandoned })`: the broker's own
  // register (refusing if the page is no longer this origin); `savedHost(entryId)`; `cancel(transferSession)`: drops a
  // parked transfer. Resolves the reply's `capture` fields, or null (nothing to say).
  async function offer({ lane, origin, deadlineAtMs, status, register, savedHost, cancel = () => {} }) {
    const site = siteOf(origin), host = hostOf(origin);
    if (site === null || host === null) return null;
    const siteKey = `${lane}|${site}`;
    const fields = more => ({ capture: { mode: 'automatic', ...more } });
    const once = more => { if (hinted.has(siteKey)) return null; hinted.add(siteKey); return fields(more); };
    const later = () => fields({ status: 'not_armed', reason: 'later', said: 'too little time was left in this reply: nothing was started; the next reply tries' });
    // What is known here, first: nothing from the broker is needed for it.
    const record = signIns.get(siteKey);
    if (record) { const used = `${siteKey}|${record.entryId}`; if (attempts.has(used)) return attempts.get(used); }
    if (!record) return once({ status: 'not_armed', reason: 'no_broker_sign_in',
      said: 'not captured on its own: no login of this site was signed in by the broker in this session. brokerPasskey {"action":"register"} captures it on request (a site with no saved entry needs one first: brokerCreateEntry)' });
    const left = () => deadlineAtMs - clock() - 25;
    if (left() < CAPTURE_FLOOR_MS) return later();
    const within = async (promise, ms) => {
      let timer;
      const bound = new Promise(resolve => { timer = setTimeout(() => resolve(TIMEOUT), Math.max(0, ms)); });
      return Promise.race([promise, bound]).finally(() => clearTimeout(timer));
    };
    let state;
    try { state = await within(Promise.resolve().then(() => status()), left()); } catch { return null; }
    if (state === TIMEOUT) return later();
    // (no authenticator here: a person's own window, the vault locked, ...: the step's own words already say what applies)
    if (state?.ok !== true) return null;
    const entries = Array.isArray(state.entries) ? state.entries : [];
    if (entries.length === 0) return once({ status: 'not_armed', reason: 'no_entry',
      said: 'no saved login for this site, so no passkey of the broker\'s was made: create its entry first (brokerCreateEntry), then brokerPasskey {"action":"register"}' });
    if (entries.length > 1) return once({ status: 'not_armed', reason: 'ambiguous',
      said: 'several saved logins for this site, so none was chosen: brokerPasskey {"action":"register","entryId":"..."} names the one' });
    const entry = entries[0], attemptKey = `${siteKey}|${entry.id}`;
    if (entry.id !== record.entryId) return once({ status: 'not_armed', reason: 'no_broker_sign_in',
      said: 'not captured on its own: the broker signed in here from another login than the one saved for this page. brokerPasskey {"action":"register"} captures it on request' });
    if (state.passkey?.entryId === entry.id) return once({ status: 'not_armed', reason: 'present',
      said: 'this login already holds a passkey of the broker\'s for this site: nothing was armed (brokerPasskey {"action":"sign-in"} uses it)' });
    if (Array.isArray(state.untrusted) && state.untrusted.some(row => row?.entryId === entry.id)) return once({ status: 'not_armed', reason: 'untrusted',
      said: 'this login\'s APC Passkey field is untrusted (its signature does not match: not written by the broker), so nothing was armed and nothing replaced' });
    let saved = null;
    try { saved = savedHost(entry.id); } catch { saved = null; }
    if (host !== saved && !record.hosts.has(host)) return once({ status: 'not_armed', reason: 'host',
      said: `not captured on its own: ${host} is not this login's own host` });
    if (state.armed || state.unsaved === true) return fields({ status: 'not_armed', reason: 'busy',
      said: 'not armed now: another passkey window is open, or a passkey made a moment ago is still waiting to be saved' });
    if (left() < CAPTURE_FLOOR_MS) return later();
    // The one attempt of this session for this site and login: used up from here, whatever comes of it.
    attempts.set(attemptKey, null);
    let abandoned = false;
    const work = Promise.resolve().then(() => register({ entryId: entry.id, origin, abandoned: () => abandoned }))
      .catch(error => ({ ok: false, code: `${error?.code ?? 'error'}`, error: `${error?.message ?? ''}`.slice(0, 200) }));
    const result = await within(work, left());
    if (result === TIMEOUT) {
      // A try that ran out of time was never armed and is dropped below: it does not use up the session's one attempt.
      attempts.delete(attemptKey);
      abandoned = true;
      // (a transfer the gate parked for this attempt after the reply stopped waiting is named to nobody: it is dropped)
      void work.then(late => { if (typeof late?.transferSession === 'string' && typeof late.transferId === 'string') { try { void cancel(late.transferSession); } catch { /* gone */ } } });
      return fields({ status: 'not_armed', reason: 'time',
        said: 'the passkey did not arm within this reply\'s time and this try is dropped: the next reply on this page tries again (or brokerPasskey {"action":"register"})' });
    }
    if (result?.ok === true && result.armed === 'register') return fields({ status: 'armed', entryId: entry.id,
      next: result.next ?? 'press the page\'s own button that adds a passkey', ...(Number.isSafeInteger(result.expiresInMs) ? { expiresInMs: result.expiresInMs } : {}) });
    if (typeof result?.transferId === 'string' && typeof result.transferSession === 'string') {
      const pending = fields({ status: 'pending', code: result.code, transferId: result.transferId, transferSession: result.transferSession,
        next: 'brokerTransferComplete', said: 'the new passkey waits for approval: brokerTransferComplete with this transferId and transferSession arms it once approved' });
      attempts.set(attemptKey, pending);
      return pending;
    }
    return fields({ status: 'not_armed', ...(typeof result?.code === 'string' ? { code: result.code } : {}),
      said: `not armed: ${`${result?.error ?? result?.code ?? 'the registration was refused'}`.slice(0, 200)}` });
  }

  return { noteBrokerSignIn, watching, loginForOrigin, forgetLane, observe, acted, ownSignIn, offer };
}
