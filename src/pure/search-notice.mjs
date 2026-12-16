// SEARCHNOTICE (0.10.4, item search-notice). Two things a search's results page says that the agent must hear:
//
// 1. The site's own line about the query: "Showing results for X. Search for Y instead?", "Did you mean Y?",
//    "No results for X; showing results for Y", "Search instead for Y". The engine reports what the site said and,
//    where the site offers another query, that query as a ready search call. It never decides which spelling is
//    meant and never searches again by itself. A line that only repeats the words searched ("Showing results for
//    <the query>") says nothing about the query and stays silent, as does a page without such a line.
// 2. Whether the results page is drawn: a results list, a count of results, the site's no-results line or its
//    correction line. A page with nothing drawn in its content is `blank`; a page with content but none of those
//    (a product page a search landed on) is `content`, and that is not said (unknown is silent).
//
// Pure: no DOM, no clock of its own. The page read is browser-page-surface-actions' noResultsLine (its `state`
// argument), which takes SEARCH_CORRECTION_TRIGGER from here to pick the lines; the parsing is here.

/** The phrases that make a results page's line a statement about the query (task-proof-obligations' notices use them). */
export const SEARCH_CORRECTION_PHRASES = Object.freeze(['showing results for', 'did you mean', 'including results for']);

/**
 * The page-side pick (a RegExp source, case-insensitive, Unicode): a short block of the page's own words that holds
 * one of these is handed back as a candidate line. Parsing and the decision stay here.
 */
export const SEARCH_CORRECTION_TRIGGER = String.raw`\b(?:did you mean|were you looking for|(?:showing|including|displaying) results for|search (?:instead|only) for|search for\b[^.?!]{1,80}?\binstead|(?:no|zero|0) (?:results?|matches)(?: were| was)?(?: found)? for)\b`;

const MAX_SAID = 240;
const MAX_QUERY = 80;
const MAX_WORDS = 10;
const STOP = String.raw`(?:\s*(?:\?|!|$|[.;](?:\s|$))|\s+instead\b)`;
const LEAD = String.raw`\s*[:\-–—]?\s*`;
// Offers: the query the site proposes in place of the one sent.
const OFFERS = [
  new RegExp(String.raw`\bdid you mean${LEAD}(.+?)${STOP}`, 'iu'),
  new RegExp(String.raw`\bwere you looking for${LEAD}(.+?)${STOP}`, 'iu'),
  new RegExp(String.raw`\bsearch (?:instead|only) for${LEAD}(.+?)${STOP}`, 'iu'),
  new RegExp(String.raw`\bsearch for\s+(.+?)\s+instead\b`, 'iu'),
];
// Showing: the query the results on the page are for.
// (It ends where the site's next sentence begins, with or without a full stop: "…for apple watch Search instead for…".)
const SHOWING = [
  new RegExp(String.raw`\b(?:showing|including|displaying) results for${LEAD}(.+?)(?:${STOP}|,\s|\s+(?=search (?:instead|only) for\b|did you mean\b))`, 'iu'),
];
// Words that relate nothing to a query when they are all an offer and the query share (review: "the", "for").
const FUNCTION_WORDS = new Set(['a', 'an', 'the', 'of', 'for', 'to', 'in', 'on', 'at', 'by', 'and', 'or', 'with', 'from', 'it', 'is']);

const squash = value => `${value ?? ''}`.normalize('NFKC').toLowerCase().replace(/[^\p{L}\p{N}]+/gu, ' ').trim();
const wordsOf = value => squash(value).split(' ').filter(Boolean);
const unquote = value => `${value ?? ''}`.replace(/\s+/gu, ' ').trim()
  .replace(/^["“”'‘’«»„]+/u, '').replace(/["“”'‘’«»„]+$/u, '').trim();

// A query the line names: words, short, no address.
function queryOf(raw) {
  const text = unquote(raw);
  if (text.length === 0 || text.length > MAX_QUERY || /https?:|www\./iu.test(text)) return null;
  const words = wordsOf(text);
  return words.length > 0 && words.length <= MAX_WORDS ? text : null;
}
// Edit distance (insert, delete, substitute; a swap of two neighbours counts one), bounded: stops past `most`.
function distance(a, b, most) {
  if (Math.abs(a.length - b.length) > most) return most + 1;
  let before = null, row = Array.from({ length: b.length + 1 }, (_, j) => j);
  for (let i = 1; i <= a.length; i += 1) {
    const next = [i];
    let best = i;
    for (let j = 1; j <= b.length; j += 1) {
      let cost = Math.min(row[j] + 1, next[j - 1] + 1, row[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
      if (before && i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) cost = Math.min(cost, before[j - 2] + 1);
      next.push(cost);
      best = Math.min(best, cost);
    }
    if (best > most) return most + 1;
    before = row; row = next;
  }
  return row[b.length];
}
/**
 * Close: an offered word and a searched word that are the same word, or the same word misspelt or cut. The measure:
 * both words carry meaning (not a function word such as "the", "to", "for"), and they are equal, or both have 3
 * letters or more and one begins the other ("xyz", "xyzzy") or they differ by at most 1 edit (shorter word of 3 to 5
 * letters) or 2 edits (6 letters or more); an edit is an insertion, a deletion, a substitution or a swap of neighbours.
 */
export function wordsClose(offered, asked) {
  for (const x of offered) {
    if (FUNCTION_WORDS.has(x)) continue;
    for (const y of asked) {
      if (FUNCTION_WORDS.has(y)) continue;
      if (x === y) return true;
      const shorter = Math.min(x.length, y.length);
      if (shorter < 3) continue;
      if (x.startsWith(y) || y.startsWith(x)) return true;
      if (distance(x, y, shorter >= 6 ? 2 : 1) <= (shorter >= 6 ? 2 : 1)) return true;
    }
  }
  return false;
}
const firstMatch = (patterns, line) => {
  for (const pattern of patterns) {
    const found = pattern.exec(line);
    const query = found ? queryOf(found[1]) : null;
    if (query !== null) return query;
  }
  return null;
};

/**
 * The notice for the agent, from the candidate lines the page read handed back and the words that were searched.
 * `{ said, offered?, call?, showing? }`, or null (silent): no line; no query to compare with; a line that offers the
 * words searched again; results "for" the words searched (or for fewer of them: a site's own trimming is no change).
 */
export function searchCorrectionOf(lines, query) {
  const asked = wordsOf(query);
  if (!Array.isArray(lines) || lines.length === 0 || asked.length === 0) return null;
  const askedSet = new Set(asked);
  let offered = null, showing = null;
  const said = [];
  for (const raw of lines.slice(0, 4)) {
    if (typeof raw !== 'string') continue;
    const line = raw.replace(/\s+/gu, ' ').trim();
    if (line.length < 8 || line.length > 300) continue;
    let useful = false;
    const offer = firstMatch(OFFERS, line);
    // Not an offer: "did you mean to <do something>" (a question about the action), or words unrelated to the words
    // searched (a book title, another product, a line an earlier search left).
    if (offer !== null && squash(offer) !== asked.join(' ') && !/^to\s/iu.test(offer) && wordsClose(wordsOf(offer), asked)) {
      // Several offers in one ("massage, messages or message board"): the line is said, no one of them is chosen.
      if (!/,|\sor\s|\//iu.test(offer)) offered ??= offer;
      useful = true;
    }
    const shown = firstMatch(SHOWING, line);
    // Results for other words: a word the query did not have, and one of the query's words gone (a correction),
    // never only words dropped or added around the query (a site's own trimming, a place it added).
    if (shown !== null) {
      const words = wordsOf(shown);
      const added = words.some(word => !askedSet.has(word));
      const lost = asked.some(word => !words.includes(word));
      if (added && lost && wordsClose(words, asked)) { showing ??= shown; useful = true; }
    }
    if (useful && !said.includes(line)) said.push(line);
  }
  if (said.length === 0) return null;
  const text = said.join(' ').slice(0, MAX_SAID);
  return { said: text, ...(showing !== null ? { showing } : {}),
    ...(offered !== null ? { offered, call: { op: 'search', text: offered } } : {}) };
}

/**
 * The state of a results page from one page read (noResultsLine with `state`). The page's content is what it shows
 * outside its banner, navigation, side column and footer.
 * - `drawn`: a no-results line, two or more result links, a count of results, or a correction line;
 * - `blank` (an empty shell): no word, no link, no picture, frame, canvas or drawing in the content (a form's bare
 *   controls, such as the search box itself, are no content drawn);
 * - `loading`: some content, but the document's own HTML is still arriving (readyState "loading");
 * - `content`: anything else drawn (a one-line answer, a sign-in wall, a page in another language): drawn, said as
 *   nothing more;
 * - `unknown`: no read, or a read cut by its bound (a page that large is drawn; unknown is silent).
 */
export function searchPageState(facts) {
  if (!facts || typeof facts !== 'object' || facts.truncated === true || !facts.state || typeof facts.state !== 'object') return 'unknown';
  const state = facts.state;
  if ((typeof facts.line === 'string' && facts.line.length > 0) || state.listed >= 2 || state.counted === true
    || (Array.isArray(state.corrections) && state.corrections.length > 0)) return 'drawn';
  if (state.chars === 0 && state.anchors === 0 && state.media === 0 && !(state.listed > 0)) return 'blank';
  if (state.ready === 'loading') return 'loading';
  return 'content';
}

/**
 * Waits for a results page to be drawn, within `until`: reads again (every `intervalMs`) only while the page is an
 * empty shell, its own HTML is still arriving, or `busy()` (the navigation the op caused is still pending). Any drawn
 * content ends it at the first read; an unreadable page ends it at once. Returns the last state, the last read and
 * the time waited.
 *
 * H15 (0.10.5): a read is begun only with `floorMs` of the wait left (the caller passes the op's OP_MIN_WAIT_MS,
 * src/apc-op-bounds.mjs; this module imports nothing). A read begun with a sliver of time misses its deadline, and a
 * page read that misses its deadline marks the renderer unresponsive: the op's next step then refuses with "a page
 * action did not answer before its deadline" instead of its own answer. So the wait sleeps again only when a read
 * still fits after the sleep, and a sleep that ran late ends the wait with the last read's state.
 */
export async function waitForDrawn({ read, until, busy = () => false, sleep, now = Date.now, intervalMs = 250, floorMs = 0 }) {
  const began = now();
  // (floorMs 0: as before the floor, read for read.)
  const fits = () => floorMs <= 0 || until - now() >= floorMs;
  if (!fits()) return { state: 'unknown', facts: null, waitedMs: 0 };
  let facts = await read();
  let state = searchPageState(facts);
  while ((state === 'blank' || state === 'loading' || (state !== 'unknown' && busy() === true)) && now() + intervalMs + floorMs < until) {
    await sleep(intervalMs);
    if (!fits()) break;
    facts = await read();
    state = searchPageState(facts);
  }
  return { state, facts, waitedMs: Math.max(0, now() - began) };
}

/** The plain words of a results page still blank after the wait, for a search (`op: 'search'`) or a refine. */
export function undrawnWords(op, waitedMs) {
  const seconds = Math.round(Math.max(0, waitedMs) / 100) / 10;
  return op === 'refine'
    ? `the page was still an empty shell after ${seconds} s (no words, links or pictures in its content), so there was nothing drawn to refine yet: describe once it has drawn, then refine again`
    : `the search was sent, but its results page was still an empty shell after ${seconds} s (no words, links or pictures in its content): not done yet, describe (it waits for the page) before refine, extract or another search`;
}

/** The notice as one line an agent reads (client-render). */
export function searchNoticeLine(notice) {
  if (!notice || typeof notice !== 'object' || typeof notice.said !== 'string' || notice.said.length === 0) return null;
  const quoted = JSON.stringify(notice.said);
  if (notice.call && typeof notice.call.text === 'string') {
    return `the site says about the query: ${quoted} — its offered search, as a call: ${JSON.stringify(notice.call)}`;
  }
  if (typeof notice.showing === 'string') {
    return `the site says about the query: ${quoted} — the results shown are for ${JSON.stringify(notice.showing)}, not the words searched`;
  }
  return `the site says about the query: ${quoted}`;
}
