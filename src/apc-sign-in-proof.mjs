// Whose login a session is, by what the site itself keeps of the sign-in.
//
// When the broker fills a login, the marks of the site's cookies and of its token-like storage entries are taken; when the
// sign-in form is gone they are taken again. What changed between is the sign-in's own trace. While that trace stands, the
// session is that login's. When it changes, somebody else may have come in: by an account chooser, a link from a mail, a
// script. No button's name has to be guessed for that. Marks are salted digests, held in memory only; never a value.
//
// Two questions are answered from it, of different weight:
//   proven(site)  for another agent that asks for this login's session: only while the trace has never changed.
//   login(site)   for a task learned here. A site that renews its cookies with every request changes them by itself; there a
//                 change says nothing, and the login stands. A site that was steady and then changed has another account.

const SENDS = new Set(['navigate', 'clickPhrase', 'click', 'press', 'submit', 'advance', 'eval', 'runFlow', 'search', 'refine', 'check', 'fill',
  'dispatch', 'dismiss', 'scroll', 'drag', 'signIn', 'brokerFill', 'brokerPrivateFill', 'brokerPasskey', 'handoff']);
// Counters, load balancers and bot checks: they change by themselves and name nobody.
const NOBODYS = /^(?:_ga|_gid|_gat|_gcl|_fbp|_fbc|_hj|_pk_|_uet|_clck|_clsk|_dd_s|_scid|_tt_|_pin_|__utm|__hs|hubspotutk|amplitude|AMP_|mp_|ajs_|intercom|optimizely|Optanon|CookieConsent|AWSALB|ARRAffinity|BIGip|visid_|incap_|nlbi_|reese84|__cf|cf_|_cf|ak_bmsc|bm_|_abck|datadome|_px|TS[0-9a-f]{6,})/iu;
// Words of a control by which a person changes who he is on a site, also where the site keeps the same cookie.
const OTHER_ACCOUNT = /\b(?:switch\s+(?:\S+\s+){0,4}(?:account|user|profile|login|identity)s?|(?:change|choose|select|use)\s+(?:\S+\s+){0,3}(?:account|user|login|identity)s?|(?:sign|log)\s?-?in\s+(?:as|with|to)|continue\s+as|not\s+you|impersonate|act\s+as)\b/iu;

export const signInMarkCounts = name => typeof name === 'string' && name !== '' && !NOBODYS.test(name);

export function createSignInProof({ siteNow, marksNow }) {
  const records = new Map(); // site -> { entryId, before, trace: Map | null, doc, steady, turns, rotates, proven, acted, script }
  const read = async site => { try { const taken = await marksNow(site); return taken && Array.isArray(taken.marks) ? { ...taken, marks: new Map(taken.marks) } : null; } catch { return null; } };
  const here = () => { try { return siteNow(); } catch { return null; } };

  // What of the trace is not as it was. A storage entry is compared only where the page shown can see it.
  const changed = (record, now) => [...record.trace].some(([key, mark]) => {
    const origin = key.startsWith('s|') ? key.split('|')[1] : null;
    return (origin === null || origin === now.origin) && now.marks.get(key) !== mark;
  });

  async function look(site, record) {
    const now = await read(site);
    if (now === null) { record.proven = false; return; }
    if (record.trace === null) {
      // The form, or the box for a code, is still there: the sign-in is not over.
      if (now.signInShown !== false) return;
      const own = [...now.marks].filter(([key, mark]) => record.before === null || record.before.get(key) !== mark);
      record.trace = new Map(own.length > 0 ? own : now.marks);
      record.proven = record.trace.size > 0 && record.before !== null;
      Object.assign(record, { acted: false, script: false, doc: now.doc });
      return;
    }
    const acted = record.acted, loaded = now.doc !== record.doc;
    record.acted = false;
    record.doc = now.doc;
    if (!changed(record, now)) {
      // Only an act after which the page was loaded anew says that the site leaves its marks alone. If it changed once
      // before and stands now, the site does not renew by itself: that change was a switch.
      if (!acted || !loaded) return;
      if (record.turns === 1) records.delete(site); else record.steady += 1;
      return;
    }
    record.proven = false;
    record.turns += 1;
    if (record.script || (record.steady > 0 && !record.rotates)) { records.delete(site); return; }
    if (record.turns > 1) record.rotates = true;
    for (const key of record.trace.keys()) if (now.marks.has(key)) record.trace.set(key, now.marks.get(key));
  }

  return Object.freeze({
    /** The broker filled this login's password on `site`; called before the form is sent. */
    async note(site, entryId) {
      if (typeof site !== 'string' || !site || typeof entryId !== 'string' || !entryId) return;
      const record = { entryId, before: null, trace: null, doc: null, steady: 0, turns: 0, rotates: false, proven: false, acted: false, script: false };
      records.set(site, record);
      record.before = (await read(site))?.marks ?? null;
    },
    /** Before every command: what the one before it did to the sign-in, and what this one may do. */
    async step(command, { own = false } = {}) {
      if (records.size === 0) return;
      const site = here(), record = records.get(site);
      if (!record) return;
      if (record.trace === null || record.acted) await look(site, record);
      if (own || !records.has(site) || !SENDS.has(command?.op)) return;
      const words = [command.phrase, command.label, command.target?.name].filter(word => typeof word === 'string').join(' ');
      if (record.trace !== null && OTHER_ACCOUNT.test(words)) { records.delete(site); return; }
      record.acted = true;
      record.script = command.op === 'eval' || command.op === 'runFlow';
    },
    /** The login whose session this provably still is, or null. Looks now. */
    async proven(site) {
      const record = records.get(site);
      if (!record) return null;
      if (site !== here()) return null;
      await look(site, record);
      return records.get(site) === record && record.trace !== null && record.proven ? record.entryId : null;
    },
    /** The login a task learned on `site` is filed under, or null: a change nobody has explained yet counts as another account. */
    async login(site) {
      const record = records.get(site);
      if (!record) return null;
      if (site === here()) await look(site, record);
      return records.get(site) === record && (record.turns === 0 || record.rotates) ? record.entryId : null;
    },
    /**
     * A request of APC's own for a page of this site, with nobody else acting: a cookie the site renews with its answer is the
     * same sign-in's. What had changed before it is judged first, as ever.
     */
    async ownRequest(site, work, renewedBy = () => new Map()) {
      const record = records.get(site);
      if (!record || record.trace === null || site !== here()) return work();
      await look(site, record);
      const stands = () => records.get(site) === record && record.trace !== null;
      if (!stands()) return work();
      const answer = await work(), now = await read(site);
      // Only what this very answer set, and only when nobody else's sign-in page was on the way.
      const renewed = renewedBy(answer);
      if (stands() && now !== null) for (const key of record.trace.keys()) for (const [name, mark] of renewed) if (key.startsWith('c|') && key.endsWith(`|${name}`) && now.marks.get(key) === mark) record.trace.set(key, mark);
      return answer;
    },
    end(site) { records.delete(site); },
    clear() { records.clear(); },
  });
}

/** Runs in the page, in APC's isolated world: marks of token-like storage entries, and whether a sign-in box is shown. */
export function signInSurface(options) {
  const digest = text => { let a = 0xdeadbeef ^ options.salt, b = 0x41c6ce57 ^ options.salt; for (let i = 0; i < text.length; i += 1) { const c = text.charCodeAt(i); a = Math.imul(a ^ c, 2654435761); b = Math.imul(b ^ c, 1597334677); }
    a = Math.imul(a ^ (a >>> 16), 2246822507) ^ Math.imul(b ^ (b >>> 13), 3266489909); b = Math.imul(b ^ (b >>> 16), 2246822507) ^ Math.imul(a ^ (a >>> 13), 3266489909); return `${(b >>> 0).toString(16)}${(a >>> 0).toString(16)}`; };
  const marks = [];
  for (const [kind, store] of [['local', () => localStorage], ['session', () => sessionStorage]]) {
    try { const held = store(); for (let i = 0; i < Math.min(held.length, 400); i += 1) { const name = held.key(i); if (/token|auth|session|jwt|user|account|login|credential|identity|bearer|\bsid\b/iu.test(name) && marks.length < 100) marks.push([`s|${location.origin}|${kind}|${name}`, digest(`${held.getItem(name)}`)]); } } catch { /* a page without storage */ }
  }
  const shown = el => el.getClientRects().length > 0;
  const code = el => /one-time-code/iu.test(el.autocomplete) || /\botp\b|one.?time|verification|passcode|\b2fa\b|\bmfa\b|security.?code|auth.?code/iu.test(`${el.name} ${el.id} ${el.getAttribute('aria-label') ?? ''} ${el.placeholder ?? ''} ${[...(el.labels ?? [])].map(label => label.textContent).join(' ')}`);
  const boxes = [...document.querySelectorAll('input')].slice(0, 400);
  return { origin: location.origin, marks, signInShown: boxes.some(el => shown(el) && (el.type === 'password' || (['text', 'tel', 'number', ''].includes(el.type) && code(el)))) };
}
