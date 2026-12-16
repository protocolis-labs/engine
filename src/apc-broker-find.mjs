// The broker's front door (D-526 piece 4): find an entry by its words, or
// read the whole vault a page at a time. Both work on the vault's descriptors —
// titles, sites, folders, field labels, types, tags — never on values: no
// value is read to answer them, and none is in the answer.
//
// A search word matches an entry when it is one of the entry's words or the
// start of one (exact before prefix in the order); every word must match.
// Answers are bounded (`limit`, at most 25) and say how many matched in all
// (`total`) and where the next page starts (`next`), so a large vault is read
// in pages instead of cut off.
//
// AGENTADDR01431 (owner, 4 Dec 2026): the one exception to "never a value". An address, an email or a phone item, and a
// profile's home and work address, are read by the agent unless the person hid the entry: where the caller passes
// `values` (the vault's own agentReadableValues, which makes every test itself), such an entry also carries
// `values: { meaning: text }`. The field rows stay as they were, and an entry with nothing readable is as before.

import { brokerDisplaySite } from './apc-broker-site.mjs';
import { mayHoldAgentValues } from './apc-broker-personal-policy.mjs';
import { loginAddressQuery, loginSite, loginSiteMatch } from './pure/login-site-address.mjs';

export const BROKER_PAGE_DEFAULT = 25;
export const BROKER_FIND_DEFAULT = 10;
export const BROKER_PAGE_MAX = 25;

const WORD = /[\p{L}\p{N}]+/gu;
const wordsOf = value => `${value ?? ''}`.normalize('NFKC').toLowerCase().match(WORD) ?? [];
const hostOf = origin => {
  try { return new URL(origin).hostname; } catch { return null; }
};

export class BrokerFindError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrokerFindError';
    this.code = code;
  }
}
const fail = (code, message) => { throw new BrokerFindError(code, message); };

function pageBounds({ limit, after }, fallback) {
  if (limit !== undefined && (!Number.isSafeInteger(limit) || limit < 1 || limit > BROKER_PAGE_MAX)) {
    fail('broker_page_invalid', `limit is a whole number from 1 to ${BROKER_PAGE_MAX}`);
  }
  if (after !== undefined && (typeof after !== 'string' || !/^\d{1,6}$/u.test(after))) {
    fail('broker_page_invalid', 'after is the `next` a previous answer gave');
  }
  return { limit: limit ?? fallback, offset: after === undefined ? 0 : Number(after) };
}

// What an answer says of an entry: who it is, where it belongs, what it holds
// (field labels and whether each is protected), never a value. APC's own
// bookkeeping fields are left out, and so are empty plain ones when the caller
// can tell (`empty(id, label)`, answered from a field's length, never its
// value). A protected field is always listed, empty or not, as brokerList
// lists it: whether a secret is empty is not said either (D-526 review).
export function brokerEntrySummary(entry, { empty = null, references = false, values = null } = {}) {
  const site = brokerDisplaySite(entry.origin);
  const readable = typeof values === 'function' && mayHoldAgentValues(entry) ? values(entry.id) : null;
  return {
    id: entry.id, title: entry.title, ...(site ? { site } : {}),
    ...(entry.folder ? { folder: entry.folder } : {}), ...(entry.type ? { type: entry.type } : {}),
    fields: (entry.fields ?? []).filter(field => !/^apc /iu.test(field.label)
      && (field.protected === true || !(typeof empty === 'function' && empty(entry.id, field.label) === true)))
      .map(field => ({ label: field.label, protected: field.protected === true,
        ...(references ? { reference: `broker://id=${encodeURIComponent(entry.id)}/${encodeURIComponent(field.label)}` } : {}),
        ...(typeof field.kind === 'string' ? { kind: field.kind } : {}) })),
    // The broker's own passkey for the site (D-526): said, never shown.
    ...((entry.fields ?? []).some(field => field.label === 'APC Passkey') ? { passkey: true } : {}),
    // AGENTADDR01431: an address-like entry's values as the agent may read them; a hidden one says that it is hidden.
    ...(readable ? { values: { ...readable } } : {}),
    ...(entry.hiddenFromAgent === true ? { hiddenFromAgent: true } : {}),
    ...(Array.isArray(entry.tags) && entry.tags.length ? { tags: [...entry.tags] } : {}),
    ...(entry.modifiedAt ? { modifiedAt: entry.modifiedAt } : {}),
  };
}

// AGENTADDR01431: listed entries, each with its agent-readable values where the vault gives any (`values`, as above). An
// entry with none is the same object as before, so a listing without address-like entries is unchanged.
export function withAgentValues(entries, values) {
  if (typeof values !== 'function') return entries;
  return entries.map(entry => { const readable = mayHoldAgentValues(entry) ? values(entry.id) : null; return readable ? { ...entry, values: { ...readable } } : entry; });
}

// The vault a page at a time: the listing's own descriptors (as brokerList
// always gave them), `total`, and `next` while more remain.
export function pageBrokerEntries(listing, options = {}) {
  const { limit, offset } = pageBounds(options, BROKER_PAGE_DEFAULT);
  const entries = Array.isArray(listing?.entries) ? listing.entries : [];
  const page = withAgentValues(entries.slice(offset, offset + limit), options.values);
  return {
    ...(Array.isArray(listing?.folders) ? { folders: listing.folders } : {}),
    entries: page.map(entry => ({ ...entry,
      ...(entry.origin !== undefined ? { origin: brokerDisplaySite(entry.origin) } : {}),
      ...(entry.site !== undefined ? { site: brokerDisplaySite(entry.site) } : {}),
    })), total: entries.length,
    ...(offset + page.length < entries.length ? { next: String(offset + page.length) } : {}),
  };
}

// The entries whose words hold every wanted word, best first: [{ entry, score, index, where }].
function entriesByWords(rows, wanted) {
  const scored = [];
  for (const [index, entry] of rows.entries()) {
    const places = [
      ['title', wordsOf(entry.title)],
      ['site', wordsOf(hostOf(brokerDisplaySite(entry.origin)) ?? brokerDisplaySite(entry.origin))],
      ['folder', wordsOf(entry.folder)],
      ['field', (entry.fields ?? []).flatMap(field => wordsOf(field.label))],
      ['type', wordsOf(entry.type)],
      ['tag', (entry.tags ?? []).flatMap(tag => wordsOf(tag))],
    ];
    let score = 0;
    const where = new Set();
    const all = wanted.every(word => {
      let best = 0;
      for (const [place, have] of places) {
        const exact = have.includes(word);
        const prefix = !exact && have.some(token => token.startsWith(word));
        if (exact || prefix) {
          where.add(place);
          best = Math.max(best, (exact ? 2 : 1) + (place === 'title' ? 2 : place === 'site' ? 1 : 0));
        }
      }
      score += best;
      return best > 0;
    });
    if (all) scored.push({ entry, score, index, where: [...where] });
  }
  scored.sort((a, b) => b.score - a.score || a.index - b.index);
  return scored;
}

// URLSEARCH1112 Part B (owner, 11 Dec 2026): `words` that are one pasted address or one bare host find the logins saved
// for that site, in one answer. Only where the caller gives `sites` (the broker's own brokerFind does; a sign-in's named
// login does not, so nothing that chooses a login for a fill reads an address this way).
//  - Compared: the entry's own site and each extra site a person saved on it (KP2A_URL, KP2A_URL_n), nothing else: never a
//    proposed URL, a learned sign-in link or a record of use.
//  - Order: the exact host first, then the same registrable site, each in the vault's order. All of them by default (no
//    `next`); an explicit `limit` or `after` pages as before.
//  - Each entry is its id, its title, the saved site that matched (an origin, no path) and `match`: no field, no
//    reference, no value. Of the pasted text only the host and port are said back.
//  - No login saved for the site (Leader, 11 Dec 08:59Z: no false "none" for a login that only has the site in its
//    title): the same call searches by the site's own name as a word (`booking` for booking.com), as the word search
//    does, and marks those `match: 'words'`. A site match never has word rows added. Neither: it says so.
export const NO_LOGIN_FOR_SITE = 'No login for this site.';
const EXTRA_SITE_FIELD = /^KP2A_URL(?:_\d+)?$/u;
function findBrokerEntriesBySite(rows, asked, options) {
  const { limit, offset } = pageBounds(options, null);
  const hits = [];
  if (asked.site !== null) {
    for (const [index, entry] of rows.entries()) {
      const saved = typeof entry.origin === 'string' && entry.origin ? [entry.origin] : [];
      if ((entry.fields ?? []).some(field => EXTRA_SITE_FIELD.test(`${field?.label ?? ''}`))) {
        let extra = null;
        try { extra = options.sites(entry.id); } catch { extra = null; }
        for (const row of Array.isArray(extra) ? extra : []) {
          if (EXTRA_SITE_FIELD.test(`${row?.field ?? ''}`) && typeof row.url === 'string') saved.push(row.url);
        }
      }
      const hit = loginSiteMatch(asked.site, saved);
      if (hit !== null) hits.push({ entry, index, rank: hit.rank, site: hit.site });
    }
    hits.sort((a, b) => b.rank - a.rank || a.index - b.index);
    const name = hits.length === 0 ? wordsOf(asked.site.name).slice(0, 8) : [];
    if (name.length > 0) {
      for (const row of entriesByWords(rows, name)) hits.push({ entry: row.entry, index: row.index, rank: 0, site: loginSite(row.entry.origin)?.origin ?? null });
    }
  }
  const page = hits.slice(offset, limit === null ? undefined : offset + limit);
  return {
    ...(asked.site !== null ? { address: asked.site.shown } : {}), total: hits.length,
    entries: page.map(hit => ({ id: hit.entry.id, title: hit.entry.title, ...(hit.site !== null ? { site: hit.site } : {}),
      match: hit.rank === 2 ? 'exact' : hit.rank === 1 ? 'site' : 'words' })),
    ...(offset + page.length < hits.length ? { next: String(offset + page.length) } : {}),
    ...(hits.length === 0 ? { note: NO_LOGIN_FOR_SITE } : {}),
  };
}

// Entries whose words hold every search word, best first; with no words,
// every entry in the vault's order, a page at a time.
export function findBrokerEntries(entries, words, options = {}) {
  const rows = Array.isArray(entries) ? entries : [];
  const asked = typeof options.sites === 'function' ? loginAddressQuery(words) : null;
  if (asked !== null) return findBrokerEntriesBySite(rows, asked, options);
  if (words === undefined || words === null || (typeof words === 'string' && words.trim().length === 0)) {
    const { limit, offset } = pageBounds(options, BROKER_PAGE_DEFAULT);
    const page = rows.slice(offset, offset + limit);
    return { words: '', total: rows.length, entries: page.map(entry => brokerEntrySummary(entry, { ...options, references: true })),
      ...(offset + page.length < rows.length ? { next: String(offset + page.length) } : {}) };
  }
  if (typeof words !== 'string' || words.length > 200) {
    fail('broker_find_invalid', 'brokerFind takes words: a title, a site, a folder or a field name');
  }
  const wanted = [...new Set(wordsOf(words))].slice(0, 8);
  if (wanted.length === 0) fail('broker_find_invalid', 'brokerFind takes words: a title, a site, a folder or a field name');
  const { limit, offset } = pageBounds(options, BROKER_FIND_DEFAULT);
  const scored = entriesByWords(rows, wanted);
  const page = scored.slice(offset, offset + limit);
  return {
    words: wanted.join(' '), total: scored.length,
    entries: page.map(row => ({ ...brokerEntrySummary(row.entry, { ...options, references: true }), matched: row.where })),
    ...(offset + page.length < scored.length ? { next: String(offset + page.length) } : {}),
  };
}
