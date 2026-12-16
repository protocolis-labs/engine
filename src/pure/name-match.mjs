// Pure rules for matching the words an agent gives against the names a page shows (see name-match.spec.md beside this
// file). The page is read elsewhere; this decides:
// - partial: a describe query of several words that no one item says: which items say some of its words (the most
//   first, then the page's order), how many do, and which of its words no item says — so the answer names the items
//   the query was after (a menu's "Freejazz", "Big Band", "Modern" for "Freejazz Big Band Modern") instead of
//   "0 matches";
// - twins: whether every candidate a hover's words name is the same thing said twice — the same words, the same
//   region, the same item's words, and one small item holding them all (a menu's opener button and its link to one
//   place side by side): a person points at either and the same menu opens, so the first is hovered. A header's and
//   a footer's "Resources" say the same and stand apart: two things.
// No DOM, no globals, no clock. Every input comes in as plain JSON and every answer goes out as plain JSON (nameMatch).
// The golden vectors in tests/vectors/name-match.vectors.json are the contract any implementation must pass (JS today;
// Rust → WebAssembly later).
export function nameMatch(input) {
  const plain = value => value !== null && typeof value === 'object' && !Array.isArray(value);
  if (!plain(input)) return { error: 'bad_input' };
  // The words as a person reads them: compatibility forms folded, one case, one space.
  const read = value => `${value ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim().toLowerCase();
  // Words that say nothing of an item by themselves (the "by" of "Photos by …"): left out of a partial match while
  // the query has others.
  const STOP = new Set(['a', 'an', 'the', 'of', 'by', 'in', 'on', 'at', 'to', 'for', 'and', 'or', 'with', 'from', 'is', 'are', 'as',
    'its', 'it', 'this', 'that', 'these', 'those', 'into', 'over', 'under', 'via', 'per']);

  // partial: { query, items: [{ text }], limit? } → { some, shown: [{ at, said }], unsaid, covered }.
  const partial = () => {
    const { query, items, limit = 12 } = input;
    if (typeof query !== 'string' || !Array.isArray(items) || items.length > 4_000
      || !items.every(item => plain(item) && typeof item.text === 'string')
      || !(Number.isSafeInteger(limit) && limit >= 1 && limit <= 24)) return { error: 'bad_input' };
    const words = [...new Set(read(query).split(' ').filter(Boolean))];
    if (words.length < 2) return { some: 0, shown: [], unsaid: [], covered: false };
    const meaningful = words.filter(word => word.length >= 2 && !STOP.has(word));
    const asked = meaningful.length > 0 ? meaningful : words;
    // An item says a word when one of its words starts with it ("band" in "Bandstand", never "events" in
    // "prevents"): the word where the item's words begin, or after a character that is no letter or digit.
    const says = (have, word) => {
      for (let at = have.indexOf(word); at >= 0; at = have.indexOf(word, at + 1)) {
        if (at === 0 || !/[\p{L}\p{N}]/u.test(have[at - 1])) return true;
      }
      return false;
    };
    const saying = [];
    const saidSomewhere = new Set();
    items.forEach((item, at) => {
      const have = read(item.text);
      if (!have) return;
      const said = asked.filter(word => says(have, word));
      if (said.length === 0) return;
      for (const word of said) saidSomewhere.add(word);
      saying.push({ at, said: said.length });
    });
    // Every word an item says is one of the query's: an item that says them all would have been a match.
    const ranked = saying.sort((a, b) => b.said - a.said || a.at - b.at);
    const shown = ranked.slice(0, limit);
    const shownWords = new Set();
    for (const { at } of shown) for (const word of asked) if (says(read(items[at].text), word)) shownWords.add(word);
    return { some: saying.length, shown, unsaid: asked.filter(word => !saidSomewhere.has(word)),
      covered: asked.every(word => shownWords.has(word)) };
  };

  // twins: { candidates: [{ label, region?, context? }], holder?: { apart, words, page } | null } → { twins, of }.
  const twins = () => {
    const { candidates, holder = null } = input;
    const whole = value => Number.isSafeInteger(value) && value >= 0;
    if (!Array.isArray(candidates) || candidates.length > 64
      || !candidates.every(candidate => plain(candidate) && typeof candidate.label === 'string'
        && ['region', 'context'].every(key => candidate[key] === undefined || candidate[key] === null || typeof candidate[key] === 'string'))
      || !(holder === null || (plain(holder) && whole(holder.apart) && whole(holder.words) && typeof holder.page === 'boolean'))) {
      return { error: 'bad_input' };
    }
    const of = candidates.length;
    if (of < 2 || of > 4) return { twins: false, of };
    const [first] = candidates;
    const label = read(first.label), region = read(first.region), context = read(first.context);
    // Their item's words must be known (an empty context says nothing of where they stand: two "Share" buttons far
    // apart), and the same for all of them.
    const same = label.length > 0 && context.length > 0 && candidates.every(candidate => read(candidate.label) === label
      && read(candidate.region) === region && read(candidate.context) === context);
    // And one small item holds them all: their nearest common holder at most three levels above each, of 1,000
    // characters at most, never the page itself (a header's and a footer's link of one name, each alone in its list
    // item, have the same words around them and stand apart).
    const oneItem = holder !== null && !holder.page && holder.apart <= 3 && holder.words <= 1_000;
    return { twins: same && oneItem, of };
  };

  switch (input.op) {
    case 'partial': return partial();
    case 'twins': return twins();
    default: return { error: 'unknown_op' };
  }
}
