// ENTRYHINTS1112 part 1, the owner's side of a site's map (the plan's sections 4.1, 4.2, 4.4, 4.5 and 5.1): the pure
// rules between what the owner sees (a look's links, a landing, a finished task) and the map's fold
// (src/pure/site-map.mjs). No file, no clock, no network.
import { siteOfAddress } from './task-scope.mjs';
import { entryAddress, kindsOfWords, searchPattern, SITE_MAP_KINDS, SITE_MAP_V1 } from './site-map.mjs';

// engine.entryHints (ruling 215): each key with its allowed values. `waitMs` is the longest a cold
// arrival waits for the sources after the page is in (row 7): a whole number from 0 to 2000.
export const ENTRY_HINTS_CHOICES = Object.freeze({
  enabled: Object.freeze(['on', 'off']),
  outside: Object.freeze(['public', 'all', 'off']),
  landing: Object.freeze(['auto', 'offer', 'off']),
  probe: Object.freeze(['on', 'off']),
  shared: Object.freeze(['receive', 'sync', 'off']),
  // After an unclean end (a crash, a refused write), rebuild the list of sites the person may be signed in to from the
  // browser profile's cookie store: HOST NAMES only, read-only, never a value, nothing decrypted. Off (the default): the
  // list stays unknown after an unclean end and outside lookups fail closed for every site until a sign-in is observed.
  signInRebuild: Object.freeze(['off', 'on']),
});
export const ENTRY_HINTS_WAIT_MS = Object.freeze({ default: 400, max: 2_000 });
export const ENTRY_HINTS_DEFAULTS = Object.freeze({ ...Object.fromEntries(Object.entries(ENTRY_HINTS_CHOICES).map(([key, values]) => [key, values[0]])),
  landing: 'offer', waitMs: ENTRY_HINTS_WAIT_MS.default });
export const entryHintsWaitValid = value => Number.isSafeInteger(value) && value >= 0 && value <= ENTRY_HINTS_WAIT_MS.max;
// What the engine acts on, from whatever the settings hold: an absent or unknown value is the default.
export function entryHintsSettings(raw) {
  const held = raw !== null && typeof raw === 'object' && !Array.isArray(raw) ? raw : {};
  const resolved = Object.freeze({ ...Object.fromEntries(Object.entries(ENTRY_HINTS_CHOICES).map(([key, values]) => [key, values.includes(held[key]) ? held[key] : ENTRY_HINTS_DEFAULTS[key]])),
    waitMs: entryHintsWaitValid(held.waitMs) ? held.waitMs : ENTRY_HINTS_WAIT_MS.default });
  // The feature off takes the cookie-store reader off with it, whatever was stored for it.
  return resolved.enabled === 'off' ? Object.freeze({ ...resolved, signInRebuild: 'off' }) : resolved;
}

const NAV_REGION = /\b(?:nav|navigation|menu|menubar|header|banner|footer|contentinfo)\b/iu;
// Section 5.1, the link graph: what one look of a page adds to the map of the site the page is on. Every link to the
// same site; a link to another site only when its words name a kind of entry (an "Order online" that leaves for the
// ordering service: row 8), never the rest of what a page links out to. The map's own rules drop anything personal.
export function pageLinkEntries(links, address, { limit = 200 } = {}) {
  const site = siteOfAddress(address);
  if (!site || !Array.isArray(links)) return [];
  const rows = [], seen = new Set();
  for (const link of links) {
    if (rows.length >= limit) break;
    const href = typeof link?.href === 'string' ? link.href : null;
    // (A look says at most 200 characters of an address: one cut there is not an address.)
    if (href === null || href.length >= 200 || /^(?:javascript|mailto|tel|data|blob):/iu.test(href)) continue;
    let absolute;
    try { absolute = new URL(href, address).href; } catch { continue; }
    const kept = entryAddress(absolute);
    if (kept === null || seen.has(kept.url)) continue;
    const words = [link.phrase, link.label, link.name].find(value => typeof value === 'string' && value.trim() !== '') ?? '';
    if (kept.site !== site && kindsOfWords(words).length === 0) continue;
    seen.add(kept.url);
    const where = [link.region, link.landmark, link.context].filter(value => typeof value === 'string').join(' ');
    rows.push({ url: kept.url, ...(words !== '' ? { words } : {}), region: NAV_REGION.test(where) ? 'nav' : 'page' });
  }
  return rows;
}

// The ops that are a task's own work on a page (never a navigation, a look or a finish).
export const ENTRY_ACT_OPS = Object.freeze(new Set(['clickPhrase', 'fill', 'check', 'submit', 'press', 'drag', 'upload', 'refine', 'advance', 'brokerFill', 'signIn']));
// Whether an answered op is where a task began its work: an act that left the page where it was, or one that put a
// value in (a click that only went to another page was the way there, not the work).
export const entryAct = (op, result, landed) => ENTRY_ACT_OPS.has(op) && result !== null && typeof result === 'object' && result.ok !== false
  && (landed !== true || ['fill', 'check', 'upload', 'brokerFill'].includes(op));

// Section 5.1, learned entries. `walk` is one task's way on one site, kept by the owner:
//   { site, task, startedAt, ops, offered: [url], took: url | null, actAt: url | null }
// The address a task did its first non-navigation act on is its entry; when the task is finished there, the entry is
// confirmed (with the kind the task's words name). A home page is nobody's entry: nothing to learn from it.
// (By the address as the map keeps it: a front page with a campaign's query is still the front page.)
const deep = url => { try { const { pathname, search } = new URL(entryAddress(url)?.url ?? ''); return pathname !== '/' || search !== ''; } catch { return false; } };
export function learnedChanges(walk, at) {
  if (walk === null || typeof walk !== 'object' || typeof walk.actAt !== 'string' || !deep(walk.actAt)) return [];
  const address = entryAddress(walk.actAt);
  if (address === null) return [];
  const kind = kindsOfWords(walk.task ?? '')[0] ?? null;
  return [{ at, confirm: address.url, ...(kind !== null && SITE_MAP_KINDS.includes(kind) ? { kind } : {}) }];
}

// QATAR R3 (a reviewer's final ruling, 12 Dec 02:14Z): a FOLLOWED offer whose page is then CONFIRMED earns that entry a
// confirmation, weighted HALF a landing's. `walk.followed` is the last offered address the task navigated to; the
// accepted finish confirms it when the task finished on that page or below it. A task that ACTED there is already learned
// (learnedChanges, the full weight): nothing more is earned for the same address. On Qatar the task only opened the
// retrieve form (no act), so two visits that followed the offer and confirmed the form earned nothing.
const pathBelow = (page, entry) => {
  try {
    const a = new URL(entryAddress(page)?.url ?? ''), b = new URL(entryAddress(entry)?.url ?? '');
    if (a.origin !== b.origin) return false;
    const base = b.pathname.endsWith('/') ? b.pathname : `${b.pathname}/`;
    return a.pathname === b.pathname && a.search === b.search || a.pathname.startsWith(base);
  } catch { return false; }
};
export function offerConfirmChanges(walk, finishedOn, at) {
  if (walk === null || typeof walk !== 'object' || typeof walk.followed !== 'string' || typeof finishedOn !== 'string') return [];
  const address = entryAddress(walk.followed);
  if (address === null || !deep(walk.followed) || !pathBelow(finishedOn, walk.followed)) return [];
  if (typeof walk.actAt === 'string' && entryAddress(walk.actAt)?.url === address.url) return [];
  // The fold credits the entry only for ITS OWN kind, and only when the task wanted that kind (a reviewer's CANNOT on
  // 803eb35ea: an order task following a book page re-credited its book landings as order).
  const kinds = kindsOfWords(walk.task ?? '').filter(kind => SITE_MAP_KINDS.includes(kind));
  if (kinds.length === 0) return [];
  return [{ at, confirmOffer: address.url, kinds }];
}

// Section 4.5 and row 5: what became of a navigation to a deep address. `status` is the document's own answer;
// `baseline`, when a probe measured one (part 4), is what this site's not-found page looks like ({ title?, words? });
// without it, the words a not-found page says. A sign-in wall is not a miss (part 6 keeps the target and returns).
const NOT_FOUND = /\b(?:404|page (?:was |could |can )?(?:not|n't|cannot) (?:be )?found|page not found|not found|no longer (?:available|exists?)|does(?: not|n't) exist|couldn't find (?:that|the|this) page|can(?:'t|not) find (?:that|the|this) page|page (?:is )?(?:missing|unavailable|gone)|nothing (?:was )?found here)\b/iu;
const squash = value => `${value ?? ''}`.normalize('NFKC').toLowerCase().replace(/\s+/gu, ' ').trim();
export function deepAddressOutcome({ requested, landed, status = null, title = '', heading = '', text = '', baseline = null, signIn = false } = {}) {
  const asked = entryAddress(requested);
  if (asked === null || !deep(requested)) return { miss: false };
  if (status === 404 || status === 410) return { miss: true, reason: `http_${status}` };
  if (signIn === true) return { miss: false, signIn: true };
  const arrived = typeof landed === 'string' ? entryAddress(landed) : null;
  // A silent bounce to the site's front page: asked for a deep address, standing on a home page.
  if (arrived !== null && !deep(landed) && arrived.site === asked.site) return { miss: true, reason: 'bounced_home' };
  if (Number.isSafeInteger(status) && status >= 400 && status !== 401 && status !== 403 && status !== 429) return { miss: true, reason: `http_${status}` };
  const said = squash(`${title} ${heading}`), body = squash(text);
  if (baseline !== null && typeof baseline === 'object') {
    const like = squash(baseline.title);
    if (like !== '' && squash(title) === like) return { miss: true, reason: 'soft_404' };
  }
  // The page's own name says so; or a short page whose text does (a long page that mentions "not found" is a page).
  if (NOT_FOUND.test(said) || (body.length > 0 && body.length < 600 && NOT_FOUND.test(body))) return { miss: true, reason: 'soft_404' };
  return { miss: false };
}

// Section 4.1: the one line that says what `entries` are for.
export const ENTRIES_NEXT = 'entries: this site\'s pages for the task, best first, from its map (learned = a task here did its work from it); navigate to one instead of looking for it';
export const ENTRIES_MISS_NEXT = 'that address did not open a page; entries: this site\'s pages for the task, best first; navigate to one, or describe this page';

// Section 4.4: the address a search of `words` loads, from a kept pattern.
export function searchAddress(pattern, words) {
  const kept = searchPattern(pattern);
  const text = typeof words === 'string' ? words.normalize('NFKC').replace(/\s+/gu, ' ').trim() : '';
  if (kept === null || text === '' || text.length > 200) return null;
  try { return new URL(kept.search.replace('{words}', encodeURIComponent(text))).href; } catch { return null; }
}

// The journal's line for one walk (closed fields, numbers and the map's own source names only; no address, no words).
export function entryWalkJournal(response) {
  if (response === null || typeof response !== 'object') return {};
  const whole = (value, max) => (Number.isSafeInteger(value) && value >= 0 ? Math.min(value, max) : null);
  const site = typeof response.site === 'string' && response.site.length <= 253 && /^[a-z0-9.-]+$/u.test(response.site) ? response.site : null;
  return { walk: { site, ops: whole(response.ops, 9_999), ms: whole(response.ms, 86_400_000), offered: whole(response.offered, SITE_MAP_V1.request),
    used: whole(response.used, SITE_MAP_V1.request), from: SITE_MAP_V1.sources.includes(response.from) ? response.from : null,
    end: ['act', 'finish', 'left'].includes(response.end) ? response.end : null } };
}
