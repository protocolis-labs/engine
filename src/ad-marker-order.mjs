// Pure rules for controls that share a name when one of them is marked as an advertisement (see ad-marker-order.spec.md):
// a product link and the link an advertisement draws over the same words ("Sponsored Ad - <the words>"). The marked one
// is listed last and nothing is dropped, so a list's first is the unmarked one and a choice stays a choice: no press
// follows from this rule. Two operations (adMarkerOrder):
// - marked: does a text carry an advertisement's mark, and which words remain without it;
// - order: of several controls (each by its name), the order to list them in.
// No DOM, no globals, no clock. Plain JSON in, plain JSON out. The golden vectors in
// tests/vectors/clickmiss32-ad-marker.vectors.json are the contract any implementation must pass (JS today; Rust ->
// WebAssembly later).

const MARK = '(?:sponsored|advertisements|advertisement|adverts|advert|ads|ad|promoted)(?![\\p{L}\\p{N}])';
const RUN = `${MARK}(?:[\\s,/&+]+${MARK})*`;
// A mark is a label, not a word of a name: it is set off from the name by a dash, a colon, a bar, a bracket or a slash.
const LEADING = new RegExp(`^[^\\p{L}\\p{N}]*(${RUN})([^\\p{L}\\p{N}]+)(?=[\\p{L}\\p{N}])`, 'iu');
const TRAILING = new RegExp(`(?<=[\\p{L}\\p{N}])([^\\p{L}\\p{N}]+)(${RUN})[^\\p{L}\\p{N}]*$`, 'iu');
const AFTER = /[-–—:|·•>»/)\]}]/u;
const BEFORE = /[-–—:|·•<«/([{]/u;

const squeeze = value => (typeof value === 'string' ? value : '').normalize('NFKC').toLowerCase().replace(/\s+/gu, ' ').trim();
const wordsOf = value => squeeze(value).split(/[^\p{L}\p{N}]+/u).filter(Boolean).join(' ');

// The text without its marks (the start's, then the end's), or null when it carries none.
function stripped(text) {
  let rest = squeeze(text), marked = false;
  const lead = LEADING.exec(rest);
  if (lead && AFTER.test(lead[2])) { rest = rest.slice(lead[0].length); marked = true; }
  const trail = TRAILING.exec(rest);
  if (trail && BEFORE.test(trail[1])) { rest = rest.slice(0, trail.index); marked = true; }
  return marked && /[\p{L}\p{N}]/u.test(rest) ? wordsOf(rest) : null;
}

function marked({ text } = {}) {
  if (typeof text !== 'string') return { error: 'bad_input' };
  const rest = stripped(text);
  return rest === null ? { marked: false, rest: wordsOf(text) } : { marked: true, rest };
}

// Controls with one name (its marks taken off) where some are marked and some are not: the marked ones go last, each
// group in its own order. A control is marked by its own name.
function order({ items } = {}) {
  if (!Array.isArray(items) || items.length > 4096) return { error: 'bad_input' };
  const read = items.map(item => {
    const name = typeof item?.name === 'string' ? item.name : '';
    const base = stripped(name);
    const own = base ?? wordsOf(name);
    return { own, marked: base !== null };
  });
  const plain = new Set(read.filter(entry => !entry.marked && entry.own !== '').map(entry => entry.own));
  const last = [], first = [];
  read.forEach((entry, at) => (entry.marked && plain.has(entry.own) ? last : first).push(at));
  return { order: [...first, ...last], moved: last };
}

export function adMarkerOrder(input) {
  switch (input?.op) {
    case 'marked': return marked(input);
    case 'order': return order(input);
    default: return { error: 'unknown_op' };
  }
}
