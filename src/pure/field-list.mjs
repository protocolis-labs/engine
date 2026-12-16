// Pure rules for the list a field filters (see field-list.spec.md beside this file): whether a fill's own effect says
// rows changed near the field (changed), the rows a fill's reply carries from the read near the field (listed), and
// which field an extract's `what` names by the field's own words (named). No DOM, no globals, no clock: the caller
// reads the page, this decides. Plain JSON in and out (fieldList). The golden vectors in
// tests/vectors/field-list.vectors.json are the contract any implementation must pass (JS today; Rust later).

// What counts as a row near the field: a table's or a grid's rows and cells, a list's items. A suggestion list's
// options are the fill's own (its candidates), never the field's list.
const ROW_ROLES = new Set(['row', 'listitem', 'cell', 'gridcell']);
const MAX_ROWS = 10;
const MAX_COLUMNS = 12;
const CELL_CHARS = 60;
const COLUMN_CHARS = 40;
const HEADING_CHARS = 80;
const ITEM_CHARS = 100;
const MAX_FIELDS = 50;
const MAX_WORDS = 4;
const WORDS_CHARS = 200;
const WHAT_CHARS = 400;

const isObject = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const fold = value => `${value ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim();
const lower = value => fold(value).toLowerCase();
const clip = (value, max) => (value.length <= max ? value : `${value.slice(0, max - 1)}…`);
const count = value => Number.isSafeInteger(value) && value >= 0;
const wordChar = /[\p{L}\p{N}]/u;

// changed: a list that was there near the field changed — a count of its rows (or cells, or items) that moved from
// more than none, or a row of it removed. A list appearing from nothing (a box's suggestions dropping down), the
// field's own value, its options and the page's live news are no change of the list it filters.
function changed(input) {
  const effect = input.effect;
  // (A date filled through its calendar: the calendar's grid of days is no list the field filters.)
  if (!isObject(effect) || input.dated === true) return { changed: false };
  const near = isObject(effect.near) ? effect.near : {};
  const role = entry => isObject(entry) && typeof entry.role === 'string' && ROW_ROLES.has(entry.role);
  const counted = Array.isArray(near.count) && near.count.some(entry => role(entry) && count(entry.from) && count(entry.to)
    && entry.from > 0 && entry.from !== entry.to);
  const removed = Array.isArray(near.removed) && near.removed.some(role);
  return { changed: counted || removed };
}

// listed: the read near the field (an extract's answer) as a fill's reply carries it — its count, its heading, its
// columns and at most ten rows (or items), each bounded; how many more the read holds. No list near the field: none.
function listed(input) {
  const read = input.read;
  if (!isObject(read) || read.nearMissed === true || !count(read.count)) return { listed: null };
  const out = { count: read.count };
  const heading = typeof read.under === 'string' ? fold(read.under) : '';
  if (heading) out.under = clip(heading, HEADING_CHARS);
  const rows = Array.isArray(read.rows) ? read.rows.filter(Array.isArray).slice(0, MAX_ROWS)
    .map(row => row.slice(0, MAX_COLUMNS).map(cell => (cell === null || cell === undefined ? null : clip(fold(cell), CELL_CHARS)))) : [];
  let said = 0;
  if (rows.length > 0) {
    const columns = Array.isArray(read.columns) ? read.columns.slice(0, MAX_COLUMNS).map(column => clip(fold(column), COLUMN_CHARS)) : [];
    if (columns.length > 0) out.columns = columns;
    out.rows = rows;
    said = rows.length;
  } else if (Array.isArray(read.items)) {
    const items = read.items.map(item => (isObject(item) ? fold(typeof item.title === 'string' && fold(item.title) ? item.title
      : typeof item.text === 'string' ? item.text : '') : typeof item === 'string' ? fold(item) : ''))
      .filter(Boolean).slice(0, MAX_ROWS).map(item => clip(item, ITEM_CHARS));
    if (items.length > 0) out.items = items;
    said = items.length;
  }
  if (read.count > said) out.more = read.count - said;
  if (typeof read.frame === 'string' && fold(read.frame)) out.frame = clip(fold(read.frame), HEADING_CHARS);
  return { listed: out };
}

// Whether `text` says `phrase` as whole words: no letter or digit on the side where the phrase begins or ends with
// one (checked by hand, not by look-around, so any regex engine runs it).
function saysWhole(text, phrase) {
  for (let at = text.indexOf(phrase); at >= 0; at = text.indexOf(phrase, at + 1)) {
    const before = at > 0 ? text[at - 1] : '';
    const after = text[at + phrase.length] ?? '';
    const startsWord = wordChar.test(phrase[0]);
    const endsWord = wordChar.test(phrase[phrase.length - 1]);
    if (!(startsWord && wordChar.test(before)) && !(endsWord && wordChar.test(after))) return true;
  }
  return false;
}

// Words that can name a field: 6–120 characters, two words or more, one of them of three letters or more (one word —
// "Search", "Name", "Email" — names a field too loosely to stand for a list).
function namesAField(phrase) {
  if (phrase.length < 6 || phrase.length > 120) return false;
  const words = phrase.split(/[^\p{L}\p{N}]+/u).filter(Boolean);
  return words.length >= 2 && words.some(word => (word.match(/\p{L}/gu) ?? []).length >= 3);
}

const flagOk = value => value === undefined || typeof value === 'boolean';
function namedValid(input) {
  if (typeof input.what !== 'string' || input.what.length > WHAT_CHARS || !Array.isArray(input.fields) || input.fields.length > MAX_FIELDS) return false;
  return input.fields.every(field => isObject(field) && Array.isArray(field.words) && field.words.length <= MAX_WORDS
    && field.words.every(words => typeof words === 'string' && words.length <= WORDS_CHARS)
    && flagOk(field.near) && flagOk(field.held) && flagOk(field.last));
}

// named: of the page's fields that have a list near them, the one whose own words `what` says whole — the longest
// words said; of fields saying the same, the one the last fill typed into, else one holding a value, else the first.
function named(input) {
  if (!namedValid(input)) return { error: 'bad_input' };
  const what = lower(input.what);
  if (!what) return { field: null };
  let best = null;
  input.fields.forEach((field, index) => {
    if (field.near !== true) return;
    for (const words of field.words) {
      const phrase = lower(words);
      if (!namesAField(phrase) || !saysWhole(what, phrase)) continue;
      const rank = [phrase.length, field.last === true ? 1 : 0, field.held === true ? 1 : 0];
      const better = best === null || rank[0] > best.rank[0] || (rank[0] === best.rank[0]
        && (rank[1] > best.rank[1] || (rank[1] === best.rank[1] && rank[2] > best.rank[2])));
      if (better) best = { index, words: fold(words), rank };
    }
  });
  return best === null ? { field: null } : { field: best.index, words: best.words };
}

// The one entry: { op: 'changed', effect, dated? } → { changed }; { op: 'listed', read } → { listed }; { op: 'named', what,
// fields } → { field, words? }; an unknown op answers { error: 'unknown_op' }, bad input { error: 'bad_input' }.
export function fieldList(input) {
  switch (isObject(input) ? input.op : undefined) {
    case 'changed': return changed(input);
    case 'listed': return listed(input);
    case 'named': return named(input);
    default: return { error: 'unknown_op' };
  }
}
