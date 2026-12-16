// C4 group A, A1 a (task m2wl-78): the page OFFERED a search the run never tried. Pure: plain JSON in, plain JSON out.
//
// The site's own line about a search ("Showing results for X. Search for Y instead?") is parsed by search-notice.mjs and
// said on the search reply. This keeps what the site OFFERED as a fact of the task ({ query, offered, address, tried }),
// and at the finish turns it into one finding, `query`, of the task's ONE push (finish-push.mjs): when a condition of the
// task is still not backed and the offered search was never tried. It is worded as a question: a right literal reading
// costs one round trip and no more. Said once per page during the run; never when the offered query DROPS a word the task
// states (then the site's offer is not what the task asked for).
// "Tried": a later search text, a later field value, or a later page address holds the words the offer CHANGED.

export const OFFERS_MAX = 4;
export const SEEN_MAX = 12;
const FUNCTION_WORDS = new Set(['a', 'an', 'the', 'of', 'for', 'to', 'in', 'on', 'at', 'by', 'and', 'or', 'with', 'from', 'it', 'is']);
const squash = value => `${value ?? ''}`.normalize('NFKC').toLowerCase().replace(/[^\p{L}\p{N}]+/gu, ' ').trim();
const wordsOf = value => squash(value).split(' ').filter(Boolean);
const plain = value => value !== null && typeof value === 'object' && !Array.isArray(value);

/** The words of the offer that the searched query did not have (all of its words when none differ). */
export function changedWords(asked, offered) {
  const had = new Set(wordsOf(asked));
  const changed = wordsOf(offered).filter(word => !had.has(word) && !FUNCTION_WORDS.has(word));
  return changed.length > 0 ? changed : wordsOf(offered).filter(word => !FUNCTION_WORDS.has(word));
}

// Letter edits between two words (insert, delete, substitute), bounded at 3.
function edits(a, b) {
  if (Math.abs(a.length - b.length) > 2) return 3;
  let row = Array.from({ length: b.length + 1 }, (_, j) => j);
  for (let i = 1; i <= a.length; i += 1) {
    const next = [i];
    for (let j = 1; j <= b.length; j += 1) next.push(Math.min(row[j] + 1, next[j - 1] + 1, row[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1)));
    row = next;
  }
  return Math.min(3, row[b.length]);
}
export const SITE_CORRECTION = 'site_correction';

/** True when the offered query drops a word the TASK states that the search had (function words aside). A dropped word is
 * a RESPELLING (not a drop) only when the offer came from the site's OWN correction line as the header read admits it
 * (`source` = SITE_CORRECTION) AND the line itself shows both words: the typed one and a near-spelling of it (within two
 * letter edits, four letters or more) that the offer has. Never by letters alone, never from another offered query. */
export function offerDropsTaskWord({ asked, offered, taskText, source = null, said = '' }) {
  const task = new Set(wordsOf(taskText));
  const kept = wordsOf(offered);
  const line = new Set(wordsOf(said));
  const respelled = word => source === SITE_CORRECTION && line.has(word)
    && kept.some(other => line.has(other) && other !== word && word.length >= 4 && other.length >= 4 && edits(word, other) <= 2);
  return wordsOf(asked).some(word => !FUNCTION_WORDS.has(word) && task.has(word) && !kept.includes(word) && !respelled(word));
}

const holds = (haystacks, words) => words.length > 0 && haystacks.some(text => {
  const own = new Set(wordsOf(text));
  return words.every(word => own.has(word));
});

/** The state: `{ items: [{ query, offered, said, address, told: [address], tried }], seen: [string] }`. */
export const emptyOffers = () => ({ items: [], seen: [] });

/** A search text, field value or page address the run met: marks the offers it holds, and is remembered so an offer
 * that comes LATER for words already tried is not untried. */
export function offersMet(state, texts) {
  const base = plain(state) ? state : emptyOffers();
  const list = (Array.isArray(texts) ? texts : [texts]).filter(text => typeof text === 'string' && text.trim()).map(text => text.slice(0, 400));
  if (list.length === 0) return base;
  const items = base.items.map(one => one.tried || !holds(list, changedWords(one.query, one.offered)) ? one : { ...one, tried: true });
  return { items, seen: [...base.seen, ...list].slice(-SEEN_MAX) };
}

/** A notice (search-notice.mjs `searchCorrectionOf`) the page just gave for `query` on `address`. Answers
 * `{ state, say }`: `say` false when the notice must NOT be said (its offer drops a word of the task, or it was already
 * said on this page); the offer is kept only when it will be said. A notice with no offer is said as it was. */
export function noteOffer(state, { notice, query, address = null, taskText = '', site = false }) {
  const base = plain(state) ? state : emptyOffers();
  if (!plain(notice) || typeof notice.offered !== 'string' || !notice.offered.trim()) return { state: base, say: true };
  const source = site === true ? SITE_CORRECTION : null;
  if (offerDropsTaskWord({ asked: query, offered: notice.offered, taskText, source, said: notice.said })) return { state: base, say: false };
  const key = squash(notice.offered);
  const at = typeof address === 'string' ? address : null;
  const old = base.items.find(one => squash(one.offered) === key);
  if (old && old.told.includes(at)) return { state: base, say: false };
  const tried = holds(base.seen, changedWords(query, notice.offered));
  const item = old ? { ...old, told: [...old.told, at].slice(-4) }
    : { query: `${query ?? ''}`.slice(0, 120), offered: notice.offered, said: `${notice.said ?? ''}`.slice(0, 240), address: at, told: [at], tried, ...(source ? { source } : {}) };
  const items = [...base.items.filter(one => one !== old), item].slice(-OFFERS_MAX);
  return { state: { items, seen: base.seen }, say: true };
}

/** The finding, or null. `openConditions`: the task has a condition not backed (open). Silent without an untried offer. */
export function queryFinding(state, { openConditions = false } = {}) {
  if (openConditions !== true || !plain(state)) return null;
  const item = [...state.items].reverse().find(one => !one.tried);
  if (!item) return null;
  const call = JSON.stringify({ op: 'search', text: item.offered });
  const said = item.said ? ` (its line: ${JSON.stringify(item.said)})` : '';
  return `For your search ${JSON.stringify(item.query)} the site offered ${JSON.stringify(item.offered)}${said}, and the run did not try it. `
    + `Did the task's words mean ${JSON.stringify(item.offered)}? If so, try it: ${call}; if not, the same finish stands.`;
}
