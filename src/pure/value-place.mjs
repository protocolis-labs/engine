// Pure rules for which of the places a page says a finish value is the one the finish settles on (see
// value-place.spec.md beside this file). The page's look finds every place the value stands whole; this ranks them:
// - record: a place inside the record that holds a value next to it in the finish (the title before a date, the
//   name after a price) comes first: the places of the one record box holding that neighbour (a box no other place's
//   box lies inside), while another place has none (dev-b6a112a7: "22 October 2026" framed on another event's line,
//   three records up). A neighbour beside places in records of their own ("Online", "In stock", a time zone in every
//   record) singles out none.
// - range end: a date said as a range's end ("21 – 22 October 2026", "October 21 to October 22, 2026") comes after
//   the places that say it as a date of its own (the same run: the line "21 – 22 October 2026" taken for a webinar's
//   "22 October 2026").
// The record decides first: a value its own record says only as a range's end is still that record's value.
// No DOM, no globals, no clock: the page is read elsewhere, and this decides. Every input comes in as plain JSON and
// every answer goes out as plain JSON (valuePlace ranks the places, placeChoice settles on one). The golden vectors in
// tests/vectors/value-place.vectors.json are the contract any implementation must pass (JS today; Rust → WebAssembly
// later). Words are compared by tokens, not
// by look-around, so any regex engine can run the rule.
//
// The function is self-contained (every rule and word list is declared inside it): the page's isolated look inlines
// its source, so the page and this module can never disagree.
export function valuePlace(input) {
  if (input === null || typeof input !== 'object' || Array.isArray(input) || typeof input.value !== 'string') return { error: 'bad_input' };
  const places = input.places ?? [];
  const size = entry => entry === null || (typeof entry === 'number' && Number.isFinite(entry) && entry >= 0);
  const placeOk = place => place !== null && typeof place === 'object' && !Array.isArray(place)
    && (place.before === undefined || place.before === null || typeof place.before === 'string')
    && (place.near === undefined || place.near === null
      || (Array.isArray(place.near) && place.near.length <= 2 && place.near.every(size)));
  if (!Array.isArray(places) || places.length > 64 || !places.every(placeOk)) return { error: 'bad_input' };
  // The words as a person reads them: compatibility forms folded, one case, one space.
  const read = words => `${words ?? ''}`.normalize('NFKC').toLowerCase().replace(/\s+/gu, ' ').trim();
  const tokensOf = words => words.split(/[^\p{L}\p{N}]+/u).filter(Boolean);
  const MONTHS = new Set(['jan', 'january', 'feb', 'february', 'mar', 'march', 'apr', 'april', 'may', 'jun', 'june',
    'jul', 'july', 'aug', 'august', 'sep', 'sept', 'september', 'oct', 'october', 'nov', 'november', 'dec', 'december']);
  // A day or a year: digits, a day's ordinal (21st, 22nd, 23rd, 24th).
  const numberToken = token => /^\p{N}+$/u.test(token) || /^\p{N}{1,2}(?:st|nd|rd|th)$/u.test(token);
  const value = read(input.value);
  const valueTokens = tokensOf(value);
  // Date-like: a month's name with a day or a year beside it, or a date said in numbers (2026-10-22, 22/10/2026,
  // 22.10.2026). A bare year is no date here: "2019 – 2023" says a span of years, and "© 2023" is no record.
  const dateLike = (valueTokens.some(token => MONTHS.has(token)) && valueTokens.some(numberToken))
    || /\p{N}{1,4}[./-]\p{N}{1,2}[./-]\p{N}{1,4}/u.test(value);
  // The words that join a range's two ends, as the last thing read before a place.
  const DASHES = ['-', '‐', '‑', '‒', '–', '—', '―', '−', '~', '〜'];
  const WORDS = new Set(['to', 'through', 'thru', 'until', 'till', 'til']);
  const rangeEnd = before => {
    if (!dateLike) return false;
    let rest = read(before);
    if (rest.length === 0) return false;
    const tail = rest[rest.length - 1];
    if (DASHES.includes(tail)) rest = rest.slice(0, -1);
    else {
      // A joining word stands whole at the end: the last token, nothing after it ("pluto" holds no "to").
      const tokens = tokensOf(rest);
      const last = tokens[tokens.length - 1] ?? '';
      if (!WORDS.has(last) || !rest.endsWith(last)) return false;
      rest = rest.slice(0, rest.length - last.length);
    }
    rest = rest.trim();
    // The range's first end stands just before the joiner: a day, a year or a month's name (a time, a title, a
    // number of a session — "Session 1 - …" — read as one too; the rank only orders places, it never drops one).
    const tokens = tokensOf(rest);
    const last = tokens[tokens.length - 1] ?? '';
    if (!last || !rest.replace(/\.$/u, '').endsWith(last)) return false;
    return numberToken(last) || MONTHS.has(last);
  };
  // The record: for each neighbour, the places of one record box holding it (one size: the page sends a size only for
  // a record, a box no other place's box lies inside), while some other place has none. Places in records of their
  // own, of sizes apart, are none singled out (a neighbour every record holds alike: "Online", "In stock", "CET");
  // nor are they when every place has one.
  const inRecord = places.map(() => false);
  for (const side of [0, 1]) {
    const sizes = places.map(place => (Array.isArray(place.near) && typeof place.near[side] === 'number' ? place.near[side] : null));
    const known = sizes.filter(entry => entry !== null);
    if (known.length === 0 || known.length === places.length || known.some(entry => entry !== known[0])) continue;
    sizes.forEach((entry, index) => { if (entry !== null) inRecord[index] = true; });
  }
  const ranks = places.map((place, index) => (inRecord[index] ? 0 : 2) + (rangeEnd(place.before) ? 1 : 0));
  return { dateLike, ranks };
}

// Which of the places a look found (in the order it looked at them: rank first, see valuePlace) the look settles on,
// and whether a place of rank `next` looked at after them could change that (`enough`: stop looking). Each place is
// `{ rank, inView, covered, hidden }` (in view and uncovered: open; hidden: a box keeps it from view and no turn
// brings it). The best rank the view can be turned to decides, then within it the base's order: open, else in view,
// else one the view can be turned to, else the first. A pool settled on a covered place (a dialog over the page) gives
// way to an open place of any rank (the dialog's own copy): the base never took a covered place over an open one.
// With one rank for every place this is exactly the base's choice. Self-contained, as valuePlace: the look inlines it.
export function placeChoice(input) {
  if (input === null || typeof input !== 'object' || Array.isArray(input) || !Array.isArray(input.places) || input.places.length > 64
    || (input.next !== undefined && input.next !== null && !(typeof input.next === 'number' && Number.isFinite(input.next)))) return { error: 'bad_input' };
  const placeOk = place => place !== null && typeof place === 'object' && Number.isInteger(place.rank) && place.rank >= 0
    && ['inView', 'covered', 'hidden'].every(key => typeof place[key] === 'boolean');
  if (!input.places.every(placeOk)) return { error: 'bad_input' };
  const places = input.places;
  if (places.length === 0) return { chosen: null, enough: false };
  const open = place => place.inView && !place.covered;
  const reachable = places.filter(place => !place.hidden);
  const best = Math.min(...(reachable.length ? reachable : places).map(place => place.rank));
  const pool = places.map((place, index) => index).filter(index => places[index].rank === best);
  const settled = pool.find(index => open(places[index])) ?? pool.find(index => places[index].inView)
    ?? pool.find(index => !places[index].hidden) ?? pool[0];
  const anyOpen = places.findIndex(open);
  const chosen = places[settled].covered && anyOpen >= 0 ? anyOpen : settled;
  // (After an open place nothing changes the choice; nor, past a pool settled on a place the view can be turned to,
  // anything of a worse rank.)
  const turnTo = !places[settled].hidden && !places[settled].covered;
  const enough = anyOpen >= 0 || (turnTo && typeof input.next === 'number' && best < input.next);
  return { chosen, enough };
}
