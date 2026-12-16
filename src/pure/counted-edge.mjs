// COUNTEDRANGE (0.10.4 c4): the edge of a counted set. Pure: no DOM, no I/O, no globals, no clock; plain JSON in, plain
// JSON out (src/pure/counted-edge.spec.md).
//
// A task that rests on "the top N" of a list (src/pure/task-read-scope.mjs: a `scope` of N) rests on the Nth record and
// on every record tied with it. Given the records a read returned (each a list of its cells as the page says them, a
// blank cell kept as null or '' so that a column keeps its place), this answers which record is the set's edge and the
// words a look can aim at there. Ties come only from a PLACE column: one whose first record says place 1 and in which
// every next place is either the one before (a tie: "T20", "=20", "20th") or the record's own position. Any other column
// of numbers (years, prices, bus numbers) fails that and gives no ties; a blank place cell ends the ties. The edge is then
// the Nth record alone. Nothing here reads a page or claims a count: it aims at a text cell, never an icon.

const PLACE = /^(?:t|=)?\s*(\d{1,4})\s*(?:st|nd|rd|th)?\.?$/iu;
const MAX_RECORDS = 400;
const placeOf = cell => {
  if (typeof cell !== 'string') return null;
  const m = PLACE.exec(cell.replace(/\s+/gu, ' ').trim());
  return m ? Number(m[1]) : null;
};
const words = cell => `${cell ?? ''}`.replace(/\s*(?:…|\.\.\.)\s*$/u, '').replace(/\s+/gu, ' ').trim();
const usable = value => value.length >= 6 && value.length <= 120 && /\p{L}/u.test(value);

// placeColumn: the column whose places run 1, then each the one before or its own position, over the first `upto`
// records. Answers its index or -1.
function placeColumn(records, upto) {
  const width = Math.max(0, ...records.slice(0, upto).map(record => record.length));
  for (let column = 0; column < width; column += 1) {
    let before = null, ok = upto >= 1;
    for (let at = 0; at < upto && ok; at += 1) {
      const place = placeOf(records[at][column]);
      if (place === null) { ok = false; break; }
      if (at === 0 ? place !== 1 : (place !== before && place !== at + 1)) ok = false;
      before = place;
    }
    if (ok) return column;
  }
  return -1;
}

/** countedEdge({ records, want }) -> { edge, last, ties, column, text } | { edge: null, why } | { error: 'bad_input' }.
 * `edge`: the index of the Nth record (want - 1). `last`: the index of the last record tied with it (>= edge).
 * `ties`: last - edge. `column`: the place column or -1. `text`: the words to aim a look at in the `last` record: its
 * longest text cell, never a place or a bare number, never words another record also says; null when none. */
export function countedEdge(input) {
  if (input === null || typeof input !== 'object' || !Array.isArray(input.records) || input.records.length > MAX_RECORDS
    || !input.records.every(record => Array.isArray(record) && record.length <= 64)
    || !Number.isSafeInteger(input.want) || input.want < 2 || input.want > 100) return { error: 'bad_input' };
  const records = input.records.map(record => record.map(cell => (typeof cell === 'string' ? cell : null)));
  const want = input.want;
  if (records.length < want) return { edge: null, why: 'fewer records than the set' };
  const column = placeColumn(records, want);
  let last = want - 1;
  if (column >= 0) {
    const place = placeOf(records[want - 1][column]);
    // Ties continue only while the page keeps saying the same place; a blank or other cell ends them.
    while (last + 1 < records.length && placeOf(records[last + 1][column]) === place) last += 1;
  }
  return { edge: want - 1, last, ties: last - (want - 1), column, text: aimWords(records, last, column) };
}

/** tiedLimit({ records, want, limit, most }) -> { limit } | { error: 'bad_input' }. COUNTEDTIES (0.10.4): the bound a read
 * uses when none was asked, under a task that rests on a counted set of `want`. `records`: the read's records in the
 * page's own order from the first, each a list of its cells; `limit`: the read's default bound; `most`: the most
 * records the read may answer (limit to 400). A default that would cut the records tied with the set's Nth (countedEdge:
 * a place column, the same place said again) runs on through the last of them, never past `most`. A set larger than
 * the default (the bound cuts the set itself: the agent's next read), no tie, no place column, fewer records than the
 * set: `limit` as given. */
export function tiedLimit(input) {
  if (input === null || typeof input !== 'object' || !Array.isArray(input.records)
    || !Number.isSafeInteger(input.want) || input.want < 2 || input.want > 100 || !Number.isSafeInteger(input.limit) || input.limit < 1
    || !Number.isSafeInteger(input.most) || input.most < input.limit || input.most > MAX_RECORDS) return { error: 'bad_input' };
  const { want, limit, most } = input;
  if (want > limit) return { limit };
  const at = countedEdge({ records: input.records.slice(0, most), want });
  if (at.error) return { error: 'bad_input' };
  if (at.edge === null || at.column < 0) return { limit };
  // (Review: a "place" column whose Nth record still says place 1 or 2 has set no records apart before the set's edge: a
  // field every record says alike, or nearly (a page, a flag, a status). It gives no tie to run on: the default stands.)
  const place = placeOf(input.records[want - 1][at.column]);
  return { limit: place !== null && place >= 3 ? Math.max(limit, at.last + 1) : limit };
}

/** pageWords(cell, added) -> the cell's words as the PAGE says them. PICTUREAIM (0.10.4): a table read writes a picture's
 * own words (its alt) and an icon's name into the cell in brackets, before the cell's words or after them ("Name
 * [Country]"; a flag alone in its cell, "[Country]"). The page never says those as text, so a look aimed at them finds
 * nothing. `added`: the bracketed words the read itself lists as its own (each as written, brackets and all; a read
 * never lists one that a cell's own words say in brackets too, nor one with a bracket inside it). Only a listed group
 * standing whole at one of the cell's two ends is left out, a space apart from the rest; any other bracket is the page's
 * and stays. A cell of listed groups only says nothing (''). Nothing listed, or a cell that is no string: the cell as
 * given. The records the rules here are given are cells already read through this (the owner's pageSaid). */
export function pageWords(cell, added) {
  if (typeof cell !== 'string' || !Array.isArray(added) || added.length === 0) return cell;
  let said = cell;
  for (let turn = 0; turn < 16; turn += 1) {
    const close = said.startsWith('[') ? said.indexOf(']') : -1;
    if (close > 0 && (close === said.length - 1 || said[close + 1] === ' ') && added.includes(said.slice(0, close + 1))) { said = said.slice(close + 2); continue; }
    const open = said.endsWith(']') ? said.lastIndexOf('[') : -1;
    if (open > 0 && said[open - 1] === ' ' && added.includes(said.slice(open))) { said = said.slice(0, open - 1); continue; }
    break;
  }
  return said;
}

// The words a look can aim at in record `at`: its longest text cell, never a place or a bare number, never words another
// record also says; null when none.
function aimWords(records, at, column) {
  const others = new Set(records.flatMap((one, index) => (index === at ? [] : one.map(words))));
  return records[at].map((cell, index) => ({ cell: words(cell), index }))
    .filter(({ cell, index }) => index !== column && usable(cell) && placeOf(cell) === null && !others.has(cell) && !/^[\d\s.,:+\-–−%$€£]+$/u.test(cell))
    .sort((a, b) => b.cell.length - a.cell.length)[0]?.cell ?? null;
}

/** recordWords({ records, at, column? }) -> { text } | { error: 'bad_input' }. EVIDENCEFIT (0.10.4): the words a look can
 * aim at in record `at`, by countedEdge's own rule for its `text` (the same records, the place column it found or -1).
 * The counted set runs from the list's first record to its edge: this names the first (at 0), so that a view can hold
 * the set whole. */
export function recordWords(input) {
  if (input === null || typeof input !== 'object' || !Array.isArray(input.records) || input.records.length > MAX_RECORDS
    || !input.records.every(record => Array.isArray(record) && record.length <= 64)
    || !Number.isSafeInteger(input.at) || input.at < 0 || input.at >= input.records.length
    || (input.column !== undefined && !(Number.isSafeInteger(input.column) && input.column >= -1 && input.column < 64))) return { error: 'bad_input' };
  const records = input.records.map(record => record.map(cell => (typeof cell === 'string' ? cell : null)));
  return { text: aimWords(records, input.at, input.column ?? -1) };
}

// LISTWHOLE (EVIDENCEFIT, 0.10.4): the ends of the list an answer rests on. A run that reads a whole list in one read and
// finishes with a few of its values leaves a view of those few: a judge or a person then sees a part of the list and
// cannot tell that the rest was read (16 Nov 2026: a scoreboard of nine games, every score read, four in the last
// view: "the page view cuts off ... and does not establish the complete list"). When the finish's values are said by
// two or more DIFFERENT records of the list the run read on this page, the answer is a list answer, and what it rests on
// is that list, whole: this names the words a look can aim at in its first and its last record.
const tokens = text => `${text ?? ''}`.normalize('NFKC').toLowerCase().match(/[\p{L}\p{N}]+(?:[.,:'’/+-][\p{L}\p{N}]+)*/gu) ?? [];

/** listEnds({ records, values }) -> { first, last, holding } | { first: null, why } | { error: 'bad_input' }.
 * `records`: the list as read, each a list of its cells, first record to last (2 to 400). `values`: the finish's cited
 * values (1 to 20 strings). A record HOLDS a value when every word of the value is a word of the record (in any of its
 * cells: a value may run across a row's boxes). A value counts only when exactly ONE record holds it. `holding`: how many
 * different records each hold a value of their own. The rule answers only when that is two or more. `first`, `last`: the longest text cell of the first and of the last record that is not
 * a place or a bare number, that no other record says, and that is not one of the values (the answer's own boxes are
 * already in view); null `first` with `why` when the answer does not rest on the list ('one record', 'no record') or an
 * end has no such cell ('no words'). Nothing here reads a page. */
export function listEnds(input) {
  if (input === null || typeof input !== 'object' || !Array.isArray(input.records) || input.records.length > MAX_RECORDS
    || !input.records.every(record => Array.isArray(record) && record.length <= 64)
    || !Array.isArray(input.values) || input.values.length < 1 || input.values.length > 20
    || !input.values.every(value => typeof value === 'string')) return { error: 'bad_input' };
  const records = input.records.map(record => record.map(cell => (typeof cell === 'string' ? cell : null)));
  if (records.length < 2) return { first: null, why: 'no record' };
  const said = records.map(record => new Set(record.flatMap(tokens)));
  const holders = new Set();
  let held = 0;
  for (const value of input.values) {
    const want = tokens(value);
    if (want.length === 0) continue;
    const at = said.map((set, index) => (want.every(word => set.has(word)) ? index : -1)).filter(index => index >= 0);
    // (Review LF2: a value counts only when exactly ONE record holds it. A value several records say, a shared score, a
    // shared date, a tie's place, a column's name, tells nothing about which record is cited: a lookup of one record
    // with such a value beside it is still a lookup.)
    if (at.length === 0) continue;
    held += 1;
    if (at.length === 1) holders.add(at[0]);
  }
  if (held === 0) return { first: null, why: 'no record' };
  if (holders.size < 2) return { first: null, why: 'one record' };
  const cited = new Set(input.values.map(words));
  const end = at => {
    const others = new Set(records.flatMap((one, index) => (index === at ? [] : one.map(words))));
    return records[at].map(words).filter(cell => usable(cell) && placeOf(cell) === null && !others.has(cell) && !cited.has(cell)
      && !/^[\d\s.,:+\-–−%$€£]+$/u.test(cell)).sort((a, b) => b.length - a.length)[0] ?? null;
  };
  const first = end(0), last = end(records.length - 1);
  if (first === null || last === null) return { first: null, why: 'no words' };
  return { first, last, holding: holders.size };
}

// COUNTEDWHOLE (0.10.4, main's ruling 16 Nov 2026): the counted set's edge is the tied records WHOLE, from the Nth record
// to the last one tied with it: their ROW boxes, never one record's words. (src/pure/counted-edge.spec.md, tiedPlace.)
const MARGIN = 8;
const finite = value => typeof value === 'number' && Number.isFinite(value);

/** tiedPlace({ viewHeight, topInset?, bottomInset?, rows }) -> { delta, whole, of, standing } | { error: 'bad_input' }.
 * Where the extract that returns a counted set leaves its edge. `rows`: the tied records' row boxes, the Nth record's
 * first (1 to 100 of them), in the view's coordinates. A row is whole when it lies between the bars (`topInset` from the
 * view's top, `bottomInset` from its foot). Every tied row already whole: no turn (a set that fits one view turns
 * nothing). Rows that fit between the bars: the last one's foot just above the view's foot (8 px, less when the rows
 * need it), so the records above them fill the view. Taller than that: the Nth record's top just under the top bar,
 * the first tied rows whole and the rest not. `delta` > 0 turns the page down. `whole`: the tied rows whole after the
 * turn, counted from the Nth (a cut row ends them: never counted as the edge); `of`: how many there are; `standing`:
 * the indexes of the rows whole as the view now stands. */
export function tiedPlace(input) {
  if (input === null || typeof input !== 'object' || Array.isArray(input)) return { error: 'bad_input' };
  const { viewHeight, rows } = input;
  const topInset = input.topInset ?? 0, bottomInset = input.bottomInset ?? 0;
  if (!finite(viewHeight) || viewHeight <= 0 || !finite(topInset) || !finite(bottomInset) || topInset < 0 || bottomInset < 0
    || viewHeight - topInset - bottomInset < 1 || !Array.isArray(rows) || rows.length < 1 || rows.length > 100
    || !rows.every(row => row !== null && typeof row === 'object' && finite(row.top) && finite(row.bottom) && row.bottom >= row.top)) return { error: 'bad_input' };
  const top = topInset, foot = viewHeight - bottomInset;
  const wholeAt = (row, delta) => row.top - delta >= top && row.bottom - delta <= foot;
  const standing = rows.map((row, index) => (wholeAt(row, 0) ? index : -1)).filter(index => index >= 0);
  const first = Math.min(...rows.map(row => row.top)), last = Math.max(...rows.map(row => row.bottom));
  const room = foot - top, span = last - first;
  const delta = standing.length === rows.length ? 0
    : span <= room ? last - (foot - Math.min(MARGIN, (room - span) / 2))
      : first - (top + MARGIN);
  let whole = 0;
  for (const row of [...rows].sort((a, b) => a.top - b.top)) {
    if (!wholeAt(row, delta)) break;
    whole += 1;
  }
  return { delta, whole, of: rows.length, standing };
}
