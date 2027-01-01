// Keeping a signed-in session awake while nobody uses it: what is asked for, what an answer says, and when the next
// round comes. The session program hands in the acts themselves. No sign-in, no window, no POST, and no address, value or
// page text is kept here. Times are milliseconds, so tests and the session program can bring their own clock.
const DEFAULT_PACE_MS = 5 * 60_000;
const MIN_PACE_MS = 3 * 60_000;
const MAX_PACE_MS = 15 * 60_000;
const UNKNOWN_RETRY_LIMIT = 3;
const clamp = (value, min, max) => Math.max(min, Math.min(max, value));
const positive = value => Number.isSafeInteger(value) && value > 0;

// A word of a path that may name an act. Such a page is never asked for again: the site's front page is, instead. A word
// too many here costs nothing, so the list is generous.
const ACT = /(?:^|[/_.~-])(?:(?:sign|log)[_-]?(?:out|off)|add|buy|bid|book|order|reorder|send|resend|transfer|vote|like|follow|approve|accept|decline|reject|invite|join|activate|deactivate|enable|disable|reset|unsubscribe|subscribe|archive|restore|trash|destroy|erase|delete|remove|cancel|close|checkout|cart|basket|payment|payments|pay|donate|withdraw|submit|confirm|confirmation|verify|validate|unlock|lock|start|stop|run|execute|generate|export|download|print|import|upload|publish|share|token|magic|magic-link|one-?time|callback|redirect|ticket|oauth2?|authorize|consent|impersonate|switch|clear|purge|empty|toggle|retry|build|deploy|refund|claim|redeem|create|new|copy|duplicate|merge|exit|end|quit|void|expire|revoke|grant|assign|move|rename|mark|acknowledge|dismiss|skip|apply|register|renew|upgrade|downgrade|charge|call|dial|trigger|process|sync|refresh|save|update|edit|set|add(?:to|2)[a-z]+|(?:add|buy|delete|remove|cancel|confirm|approve|unsubscribe|logout|signout)[a-z]+)(?=$|[/_.~-])/iu;
// Parts of a query that only say what is shown. With any other one the front page is asked: without its query an address can
// even do more ("clear?id=5").
const SHOWS = /^(?:page|p|tab|view|lang|locale|hl|sort|order_?by|dir|limit|offset|per_?page|size|section)$/iu;
// A long word of letters and figures mixed is a ticket or a one-time link as often as a name.
const TICKET = /^(?=.*\d)(?=.*[a-z])[a-z0-9_-]{24,}$/iu;

/** The address a round asks for: the open page's own where asking again only shows it, else its site's front page. */
export function keepAwakeTarget(address) {
  let url;
  try { url = new URL(address); } catch { return null; }
  if (!/^https?:$/u.test(url.protocol)) return null;
  const parts = url.pathname.split('/').map(part => { try { return decodeURIComponent(part); } catch { return part; } });
  // (joined words are taken apart first: addToCart, logoutUser)
  const words = parts.join('/').replace(/([a-z])([A-Z])/gu, '$1-$2').replace(/((?:log|sign)(?:out|off))(?=[a-z])/giu, '$1-');
  const shows = [...url.searchParams.keys()].every(name => SHOWS.test(name));
  if (!shows || ACT.test(words) || parts.some(part => TICKET.test(part))) return { url: `${url.origin}/`, same: url.pathname === '/' && url.search === '' };
  return { url: `${url.origin}${url.pathname}${url.search}`, same: true };
}

const SIGN_IN_PATH = /(?:^|[/_.-])(?:log-?in|sign-?in|signon|sso|saml2?|idp|auth|account-?login|session-?(?:expired|timeout|ended)|(?:logged|signed|timed)-?out|(?:log|sign)-?(?:out|off))(?=$|[/_.-])/iu;
const PASSWORD_BOX = /<input\b[^>]*\btype\s*=\s*["']?password\b/iu;

/**
 * What the site's answer says: `in`, `out` (it asks for a sign-in), or `again` (nothing about the sign-in: an error, a
 * limit, a page that is not there; a 403 is as often a limit as a sign-out). `pagePassword`: the open page has a password
 * box of its own ("Change password"). `offeredSignOut`: the answer before this one offered to sign out.
 */
export function keepAwakeAnswer({ asked, status, url, body = '', pagePassword = false, offeredSignOut = false } = {}) {
  if (status === 401) return 'out';
  if (status !== 200) return 'again';
  let from, to;
  try { from = new URL(asked); to = new URL(url ?? asked); } catch { return 'again'; }
  const moved = to.origin !== from.origin || (SIGN_IN_PATH.test(to.pathname) && !SIGN_IN_PATH.test(from.pathname));
  if (moved && (SIGN_IN_PATH.test(`${to.hostname.replace(/\./gu, '/')}/${to.pathname}`) || PASSWORD_BOX.test(body))) return 'out';
  if (PASSWORD_BOX.test(body) && pagePassword !== true) return 'out';
  if (offeredSignOut === true && !keepAwakeOffersSignOut(body) && /\b(?:log|sign)[ _-]?in\b/iu.test(body)) return 'out';
  return to.origin === from.origin ? 'in' : 'again';
}

/** Whether a page's markup offers to sign out. */
export const keepAwakeOffersSignOut = body => /(?:^|[^a-z])(?:log|sign)[ _-]?(?:out|off)(?![a-z])/iu.test(`${body ?? ''}`);

/**
 * The rounds of one session. `ask` answers `in`, `out`, `again`, `gave_way` (somebody needed the session) or `none` (nothing
 * was asked, a half-filled form for one); it adds `same: false` where the page asked for is not the open one, so that its
 * first answer is only the measure for the next. One `out` is asked again soon; the second in a row ends the rounds.
 */
export function createKeepAwakeRounder({
  clock = Date.now, session, pointerMove = async () => {}, notice = async () => {}, ask,
  paceMs: firstPaceMs = DEFAULT_PACE_MS, minPaceMs = MIN_PACE_MS, maxPaceMs = MAX_PACE_MS, soonMs = 30_000, random = Math.random,
} = {}) {
  if (typeof clock !== 'function' || typeof session !== 'function' || typeof ask !== 'function') throw new TypeError('clock, session and ask are required');
  if (![firstPaceMs, minPaceMs, maxPaceMs, soonMs].every(positive) || minPaceMs > maxPaceMs) throw new TypeError('keep-awake timing is invalid');
  let stopped = false, paceMs = firstPaceMs, lastContactAt = clock(), nextRoundAt = lastContactAt + firstPaceMs, longestGoodMs = 0;
  let shortestFailedMs = null, outs = 0, unknowns = 0, silent = 0, measured = null, held = false;
  const plan = every => { const part = Number(random()); nextRoundAt = clock() + Math.round(every * (0.8 + clamp(Number.isFinite(part) ? part : 0.5, 0, 1) * 0.4)); };
  const later = (reason, every = paceMs) => { plan(every); return { ok: false, reason, contacted: false }; };

  async function round() {
    if (stopped) return { ok: false, reason: 'stopped', contacted: false };
    let before = null;
    try { before = await session(); } catch { before = null; }
    if (before?.signedIn !== true) {
      held = false;
      unknowns += 1;
      return later('unknown_session', unknowns >= UNKNOWN_RETRY_LIMIT ? maxPaceMs : paceMs);
    }
    unknowns = 0;
    // Extras: a page that offers no empty spot or shows no notice is asked for all the same.
    try { await pointerMove(); } catch { /* the page's own business */ }
    try { await notice(); } catch { /* none pressed */ }
    let answer = null;
    try { answer = await ask(); } catch { answer = null; }
    const kind = answer?.kind ?? 'again';
    if (kind === 'gave_way') return later('gave_way', Math.min(soonMs, paceMs));
    if (kind === 'none') { held = false; return later('not_asked'); }
    if (kind === 'out') {
      // The front page of a site may show a sign-in box to everybody: its first answer is the measure, not a sign-out.
      if (answer.same === false && measured !== 'in') { measured = 'out'; held = false; return later('no_measure'); }
      outs += 1;
      if (outs < 2) return later('out_once', Math.min(soonMs, paceMs));
      const elapsed = Math.max(0, clock() - lastContactAt);
      shortestFailedMs = shortestFailedMs === null ? elapsed : Math.min(shortestFailedMs, elapsed);
      paceMs = clamp(Math.floor(shortestFailedMs / 3), minPaceMs, maxPaceMs);
      stopped = true; held = false;
      return { ok: false, reason: 'signed_out', contacted: false };
    }
    // A site in trouble is left alone longer and longer, not asked more often.
    if (kind !== 'in') { silent += 1; return later('no_answer', Math.min(maxPaceMs, soonMs * 2 ** Math.min(silent, 8))); }
    measured = 'in'; outs = 0; silent = 0; held = true;
    longestGoodMs = Math.max(longestGoodMs, clock() - lastContactAt);
    lastContactAt = clock();
    plan(paceMs);
    return { ok: true, contacted: true };
  }

  return Object.freeze({
    round,
    due: () => !stopped && clock() >= nextRoundAt,
    /** The site has just answered as to somebody signed in: only then is the session worth holding open for it. */
    holds: () => !stopped && held && clock() - lastContactAt <= maxPaceMs * 2,
    status: () => ({ paceMs, lastContactAt, nextRoundAt, longestGoodMs, stopped, held, ...(shortestFailedMs === null ? {} : { shortestFailedMs }) }),
    stop: () => { stopped = true; held = false; },
  });
}
