// Pure readings of a results summary's text (see task-summary-count.spec.md beside this file). No I/O, no globals, no
// clock: every input comes in as plain JSON, every answer goes out as plain JSON (summaryCount), and the golden vectors
// in tests/vectors/task-summary-count.vectors.json are the contract any implementation must pass.
//   countStatement: whether the whole text is one count of results ("6,280 results", "1 result") and, if so, that count.
//   readStatement (DR-157): the reader's summary parse, in the same words as src/browser-page-task-proof.mjs states it
//     (the page function cannot import; tests/task-proof-cert9-b-summary-parse.test.mjs pins the two): the count a
//     text opens with, the query it names after "for", and whether the text is that and nothing else.
//   rangeStart (DR-164): the first position of a range of positions the text states ("4–6 of 6,000"), in the same
//     words as the reader states it (tests/task-proof-cert9-dr164-range-start.test.mjs pins the two). DR-166 (item
//     small 1): a range with no "of M" counts too where the text names it as shown results ("Showing 4–6 results",
//     "Results 4–6", "4–6 results").
//   shownCount (DR-166, item small 2): the number of results a single "Showing N of M" says the page shows, in the
//     same words as the reader states it (tests/task-proof-fin-small.test.mjs pins the two).

// DR-164 (CERT9 final review): a number grouped in thousands ("6,000", "35,464", "6.280") states no count, as on main;
// every count below is plain digits.
// The whole text, NFKC-normalised, whitespace collapsed and trimmed: an integer in plain digits and the word "result"
// or "results", nothing before, between or after them.
const STATEMENT = /^(\d+) (results?)$/iu;
// A whole number in plain digits.
const C = '\\d+';
// The reader's count phrase: an optional "showing", a number, an optional range end ("1–50"), an optional "of" and a
// total, a result noun (CERT9 integration: lane e's reader phrase, so the reader and this reading stay one). A range
// without its total states no count (the range is what is shown, not how many there are). DR-164: a grouped number
// anywhere in the phrase ("1–50 of 18,581 results") makes it no count phrase.
const COUNT_PHRASE = new RegExp(`^(?:showing\\s+)?(${C})(?:\\s*[\u2013\u2014-]\\s*(${C}))?(?:\\s+of\\s+(${C}))?\\s+(results?|articles?|events?|items?|products?|matches)(?:\\s|$)`, 'iu');
// The words a summary names after "for" ("results for X", "6,280 results for X"), to the end of the text.
const FOR_QUERY = /\bfor:?\s+(.+)$/iu;
// A text read whole: the count phrase with ONE number and the noun "result(s)", then nothing or "for" and the words it
// names. Two numbers ("Showing 2 of 6,280 results", "2 of 6280 results") are never read whole (CERT9 r2 review b): the
// count is the last one, so the first, which may say the page shows fewer results than were answered, goes unread.
const WHOLE = new RegExp(`^(?:showing\\s+)?(?:${C})\\s+results?(?:\\s+for:?\\s+\\S.*)?$`, 'iu');
const norm = text => text.normalize('NFKC').replace(/\s+/gu, ' ').trim();
const number = digits => Number(digits);
// DR-164: a range of positions: a first position, a dash (hyphen, en dash, em dash or another dash) or the word "to", a
// last position, then "of" and a total ("4–6 of 6,000", "Results 4 to 6 of 6", "Showing 1-10 of 35 results"), anywhere
// in the text. Positions and total may be grouped in thousands here: a start is read only to tell whether it is the
// first position. A number glued to a letter, digit, comma, full stop, colon or slash before it opens no range.
// A single "N of M" (no range) states no start: it may be a count shown.
// DR-166 (item small 1): a range with no "of M" is a range of positions too where the text names it as shown results:
// after the word "showing" (a "result(s)" or "item(s)" between allowed: "Showing 4–6 results", "Showing results 4 to
// 6"), after the word "result(s)" or "item(s)" ("Results 4–6"), or before "result(s)" or "item(s)" ("4–6 results").
// The last position is read whole (no digit after it). A bare "A–B" names no shown results (a date, a score, a year
// span) and states no start.
const RANGE = /(?<![\p{L}\p{N},.:/])(\d+(?:[,.]\d+)*)(?:\s*[\u2010-\u2015\u2212-]\s*|\s+to\s+)\d+(?:[,.]\d+)*\s+of\s+\d|\b(?:showing\s+(?:(?:results?|items?)\s+)?|(?:results?|items?)\s+)(\d+(?:[,.]\d+)*)(?:\s*[\u2010-\u2015\u2212-]\s*|\s+to\s+)\d+(?:[,.]\d+)*(?!\p{N})|(?<![\p{L}\p{N},.:/])(\d+(?:[,.]\d+)*)(?:\s*[\u2010-\u2015\u2212-]\s*|\s+to\s+)\d+(?:[,.]\d+)*\s+(?:results?|items?)\b/giu;
// DR-166 (item small 2): a single "Showing N of M" (or "Showing N out of M"): N is the number of results the page
// says it shows. N may be grouped in thousands (only whether it is below the answers given matters; one beyond the
// safe integers is the largest safe integer). A range ("Showing 4–6 of 6") is no single N, and an "N of M" without
// "showing" ("2 of 6280 results", "Page 2 of 5") states nothing here.
const SHOWN = /\bshowing\s+(\d+(?:[,.]\d+)*)\s+(?:out\s+)?of\s+\d/giu;
// A start without its separators; one beyond the safe integers is no first position (stated as the largest one).
const position = digits => { const value = Number(digits.replace(/[,.]/gu, '')); return Number.isSafeInteger(value) ? value : Number.MAX_SAFE_INTEGER; };
// The named words without a closing full stop and one enclosing pair of quotation marks; empty is none.
const named = text => {
  const match = FOR_QUERY.exec(text);
  if (!match) return null;
  let words = match[1].replace(/\.+$/u, '').trim();
  const pair = /^(["'\u201c\u2018\u00ab\u201e])(.+)(["'\u201d\u2019\u00bb\u201c])$/u.exec(words);
  if (pair) words = pair[2].trim();
  return words.length ? words : null;
};

/** One JSON-in/JSON-out entry: ops countStatement, readStatement, rangeStart and shownCount. */
export function summaryCount(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input) || !['countStatement', 'readStatement', 'rangeStart', 'shownCount'].includes(input.op)) return { error: 'unknown_op' };
  if (input.op === 'rangeStart') {
    if (typeof input.text !== 'string') return { start: null, reason: 'not_text' };
    // 1 where every range the text states starts at the first position, else the first other start.
    const starts = Array.from(norm(input.text).matchAll(RANGE), match => position(match[1] ?? match[2] ?? match[3]));
    return starts.length ? { start: starts.find(start => start !== 1) ?? 1, reason: 'range' } : { start: null, reason: 'no_range' };
  }
  if (input.op === 'shownCount') {
    if (typeof input.text !== 'string') return { shown: null, reason: 'not_text' };
    // The smallest N where the text says it shows N of M more than once.
    const shown = Array.from(norm(input.text).matchAll(SHOWN), match => position(match[1]));
    return shown.length ? { shown: Math.min(...shown), reason: 'shown' } : { shown: null, reason: 'no_shown' };
  }
  if (input.op === 'readStatement') {
    if (typeof input.text !== 'string') return { count: null, query: null, whole: false, reason: 'not_text' };
    const text = norm(input.text), phrase = COUNT_PHRASE.exec(text);
    const numbers = phrase && !(phrase[2] && !phrase[3]) ? [phrase[1], phrase[2], phrase[3]].filter(Boolean).map(number) : [];
    const count = numbers.length && numbers.every(Number.isSafeInteger) ? numbers.at(-1) : null;
    // A text whose "for" names nothing it can state ("6 results for .") is not read whole.
    const query = named(text), whole = count !== null && WHOLE.test(text) && (query !== null || !FOR_QUERY.test(text));
    return { count, query, whole, reason: whole ? 'whole' : count !== null || query !== null ? 'part' : 'unread' };
  }
  if (typeof input.text !== 'string') return { count: null, reason: 'not_text' };
  const match = norm(input.text).match(STATEMENT);
  if (!match) return { count: null, reason: 'not_count' };
  const count = Number(match[1]);
  if (!Number.isSafeInteger(count)) return { count: null, reason: 'not_count' };
  return { count, reason: 'count' };
}
