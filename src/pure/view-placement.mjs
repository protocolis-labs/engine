// Pure rules for who places the view on a task's page (see view-placement.spec.md beside this file). A screenshot
// judge sees the screen, never the reply. Two decisions, plain JSON in and out (viewPlacement):
// - 'fact': a describe whose query matches ONE stated fact (a name and its value: "Repository: github.com/…"), and
//   names no control, link, field or tab, brings that fact into view when it lies wholly outside it, by words the page
//   found only in that fact. The crates.io detail page answered "facts: Repository: github.com/serde-rs/serde" from
//   below the fold, the view never moved, and the run that ended without finish showed the judge no repository.
// - 'ask' and 'tried': whether a describe asks the page where that one fact stands at all (a look that walks the
//   page's text for words only the fact holds), and the record that keeps it once a document and query — a placement
//   that failed is not walked and scrolled again by every later describe of that page, and a second fact below the
//   view, asked with other words, is still placed (review round 1, 17 Oct 2026).
// - 'placed': whether a scroll, find, extract or finish placed the view itself — it moved it, or showed what it
//   named — so a later read leaves that view alone. An op that moved nothing (a find of words the page does not have,
//   a scroll that could not move) places nothing.
// No DOM, no globals, no clock: the caller reads the page and scrolls, this decides. The golden vectors in
// tests/vectors/view-placement.vectors.json are the contract any implementation must pass (JS today; Rust later).

const ANCHOR_MIN = 3;
const ANCHOR_MAX = 128;
const ANCHORS_KEPT = 2;
const MOVED_PIXELS = 1;
// Words tried a document (the newest kept), each at most what keyFacts reads of a query.
const TRIED_KEPT = 32;
const QUERY_MAX = 128;
// What a describe's query can match that an agent acts on: a fact sharing those words is not what it asked for.
const ACTS = ['fields', 'activations', 'links', 'steps', 'draggables'];

const squash = value => value.replace(/\s+/gu, ' ').trim();
const hasWord = value => /[\p{L}\p{N}]/u.test(value);
const count = value => value === undefined || (Number.isSafeInteger(value) && value >= 0);
const moved = value => typeof value === 'number' && Number.isFinite(value) && Math.abs(value) > MOVED_PIXELS;

const plainObject = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const countsValid = matched => plainObject(matched) && ACTS.every(name => count(matched[name]));
// The words name something to act on too (a results list's sort, a link), or the answer was cut: the agent may be
// looking for that.
const namesControl = matched => ACTS.some(name => (matched[name] ?? 0) > 0) || matched.truncated === true;
// A query as the record keeps it: its letters as keyFacts reads them (NFKC, lower case, one space, 128 characters).
const queryKey = query => squash(query.slice(0, QUERY_MAX).normalize('NFKC').toLowerCase());
const triedValid = tried => tried === null || tried === undefined || (plainObject(tried) && typeof tried.document === 'string'
  && Array.isArray(tried.queries) && tried.queries.every(one => typeof one === 'string'));
const documentOf = value => (typeof value === 'string' && value.length > 0 ? value : null);

function ask({ document, query, tried = null, matched, walled = false }) {
  if ((document !== null && typeof document !== 'string') || typeof query !== 'string' || !triedValid(tried) || !countsValid(matched)) {
    return { error: 'bad_input' };
  }
  const at = documentOf(document);
  if (at === null) return { ask: false, why: 'no_document' };
  if (!hasWord(query)) return { ask: false, why: 'no_query' };
  if (walled === true) return { ask: false, why: 'walled' };
  if (namesControl(matched)) return { ask: false, why: 'names_control' };
  if (tried && tried.document === at && tried.queries.includes(queryKey(query))) return { ask: false, why: 'tried' };
  return { ask: true };
}

function tried({ document, query, tried: before = null, view }) {
  if ((document !== null && typeof document !== 'string') || typeof query !== 'string' || !triedValid(before)
    || (view !== null && view !== undefined && typeof view !== 'string')) return { error: 'bad_input' };
  const record = before ?? null;
  const at = documentOf(document);
  // Only a fact the look found wholly out of view cost a walk for its anchors (and maybe a scroll): that is tried.
  if (at === null || view !== 'out') return { tried: record };
  const key = queryKey(query);
  const kept = record?.document === at ? record.queries : [];
  return { tried: { document: at, queries: kept.includes(key) ? [...kept] : [...kept, key].slice(-TRIED_KEPT) } };
}

function fact({ query, facts, matched }) {
  if (typeof query !== 'string' || !Array.isArray(facts) || !plainObject(matched)) {
    return { error: 'bad_input' };
  }
  if (!countsValid(matched) || facts.some(one => one === null || typeof one !== 'object' || typeof one.key !== 'string')) {
    return { error: 'bad_input' };
  }
  if (!hasWord(query)) return { to: null, why: 'no_query' };
  if (namesControl(matched)) return { to: null, why: 'names_control' };
  if (facts.length !== 1) return { to: null, why: 'not_one_fact' };
  const [one] = facts;
  const place = one.place;
  if (place === null || typeof place !== 'object' || !['in', 'part', 'out'].includes(place.view)) return { to: null, why: 'unplaced' };
  // In view, or begun in it: a person sees it; nothing moves for it.
  if (place.view !== 'out') return { to: null, why: 'in_view' };
  if (place.side === true) return { to: null, why: 'off_side' };
  const to = [];
  for (const anchor of Array.isArray(place.anchors) ? place.anchors : []) {
    if (typeof anchor !== 'string') continue;
    const words = squash(anchor);
    if (words.length < ANCHOR_MIN || words.length > ANCHOR_MAX || !hasWord(words) || to.includes(words)) continue;
    to.push(words);
    if (to.length >= ANCHORS_KEPT) break;
  }
  if (to.length === 0) return { to: null, why: 'no_anchor' };
  return { to, fact: one.key };
}

function placed({ name, reply, look }) {
  if (typeof name !== 'string') return { error: 'bad_input' };
  if (reply === null || typeof reply !== 'object') return { placed: false };
  const turned = look !== null && typeof look === 'object' && moved(look.scrolled);
  const showed = reply.shown === true || (Array.isArray(reply.shown) && reply.shown.length > 0);
  switch (name) {
    // A scroll that moved the view, or one to words already in view (the view the agent asked for).
    case 'scroll': return { placed: moved(reply.scrolled) || reply.found === true };
    case 'find':
    case 'extract': return { placed: reply.onScreen === true || reply.shown === true || turned };
    case 'finish': return { placed: showed || turned };
    default: return { placed: false };
  }
}

// The one entry: { op: 'ask', document, query, tried, matched, walled } → { ask: true } or { ask: false, why };
// { op: 'tried', document, query, tried, view } → { tried }; { op: 'fact', query, facts, matched } → { to, fact } or
// { to: null, why }; { op: 'placed', name, reply, look } → { placed }; bad input answers { error: 'bad_input' }, an
// unknown op { error: 'unknown_op' }.
export function viewPlacement(input) {
  switch (input?.op) {
    case 'ask': return ask(input);
    case 'tried': return tried(input);
    case 'fact': return fact(input);
    case 'placed': return placed(input);
    default: return { error: 'unknown_op' };
  }
}
