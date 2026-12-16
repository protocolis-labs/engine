// READSCOPE (final finish Part 3, 0.10.4): the set of records a task's answer rests on, as distinct from a list of N
// to give back. "Count which country has the most players in the top 20", "which of the top 3 results is the
// cheapest", "how many teams from X are in the top 10": the question asks ONE aggregate or selection over the counted
// front of a list, so N is the set to read, not the number of answers. Until now the counted front was always the
// answer's size (finish-gaps' listCount), and the finish was turned back with "list all 20" on a one-line answer.
//
// This module only says which counted fronts are sets. The compiler (src/task-checklist.mjs) uses it at the one place
// it adds the counted-list condition: a front that is a set is added as `scope` INSTEAD of `listCount`, on the same
// span with the same N. Nothing is ever added where the base added nothing, so a set never changes a task's pieces or
// its start gear (main's last-round rulings, 16 Nov 2026).
//
// A front is a set when (main's rulings on both reviews):
// - it is "top N", or "first N" followed by a word of the compiler's own record words (results, items, products,
//   listings …; passed in by the compiler, nothing added here);
// - it stands right after a word that looks inside it (in / within / among / amongst / inside / of / from / out of /
//   across, "looking (only) at"), with "the", "these", "those" or a possessive ("the leaderboard's") between;
// - its sentence asks ONE aggregate or selection over the N (count, how many, number of, the most, the least, the
//   highest, the cheapest, the total, the average …);
// - and the task does NOT also ask for the members' own values: list, enumerate, name(s), their, them, each, every,
//   both, "all N", "what/who/which are", a plural attribute asked (titles, prices, names, scores, ratings, dates …),
//   "how many X do/does/did/have/has …", several picks ("which 3 …", "the 3 cheapest …"), "and say which/who"; a
//   request to PRODUCE something of the N ("a table / chart / overview / summary / ranking / spreadsheet / breakdown /
//   comparison … of") or to DO something to each of them (sort, rank, order, translate, report, bookmark; "everything",
//   "all of"; "X first", "from A to B", "sorted by"). Such a task keeps the base reading (a list of N),
//   even with a comparing word present.
// Never a set: a measure after "top N" (minute or second marks, time, distance, percent, money, lines, laps, periods,
// text units), a word joined to N, a range, a superlative right after N, a negated front (not, n't, outside, below,
// beyond, excluding, missing, dropped, failed, no longer …), a quoted span, an example. Removed after the reviews: the
// examined form ("read the first 10 results"), "all N", "leading N", "the N top …" (base had no count for them).
const NUMBERS = Object.freeze({ two: 2, three: 3, four: 4, five: 5, six: 6, seven: 7, eight: 8, nine: 9, ten: 10,
  eleven: 11, twelve: 12, thirteen: 13, fourteen: 14, fifteen: 15, sixteen: 16, seventeen: 17, eighteen: 18,
  nineteen: 19, twenty: 20, thirty: 30, forty: 40, fifty: 50, hundred: 100 });
const NUMBER = `\\d{1,3}|${Object.keys(NUMBERS).join('|')}`;
const NUMBER_ANY = `\\d+|one|${Object.keys(NUMBERS).join('|')}`;
const FRONT = new RegExp(`(?<![\\p{L}\\p{N}])(top|first)[\\s\\u2010-\\u2014-]+(${NUMBER})(?![\\p{L}\\p{N}])`, 'giu');
export const READ_SCOPE_MIN = 2;
export const READ_SCOPE_MAX = 200;
const QUOTE = /(?:"[^"\n]+"|“[^”\n]+”|‘[^’\n]+’|(?<![\p{L}\p{N}])'[^'\n]+'(?![\p{L}\p{N}]))/gu;
const CONTAINED = /(?:(?<![\p{L}\p{N}])(?:in|within|among|amongst|inside|of|from|out\s+of|across)|(?<![\p{L}\p{N}])look(?:ing|s)?\s+(?:only\s+)?at)\s+(?:(?:the|these|those)\s+)?(?:[\p{L}][\p{L}\p{N}-]*['’]s\s+)?$/iu;
const COUNTS = /(?<![\p{L}\p{N}])(?:count|counts|counting|how\s+many|how\s+much|number\s+of|most|fewest|least|best|worst|highest|lowest|cheapest|priciest|largest|smallest|biggest|longest|shortest|oldest|youngest|newest|latest|earliest|average|mean|median|total|sum|majority|percentage|fraction|proportion)(?![\p{L}\p{N}])/iu;
const ATTRIBUTES = 'names|titles|prices|costs|scores|ratings|dates|authors|points|ranks|rankings|links|urls|addresses|descriptions|details|values|numbers|reviews|times|sizes|colors|colours|brands|models|countries|teams|players|winners';
const CONTAINERS = 'table|tables|chart|charts|overview|summary|ranking|spreadsheet|breakdown|comparison|graph|sheet|matrix|rundown|digest|roundup|csv';
const ACTS_ON_EACH = 'sort|rank|order|translate|report|bookmark';
const ATTRIBUTES_IN = 'names|titles|prices|costs|scores|ratings|dates|authors|details|descriptions|images|photos|reviews|links|urls';
const VALUES = new RegExp([
  `(?<![\\p{L}\\p{N}])(?:list|lists|listed|listing|enumerate|name|names|their|them|each|every|both)(?![\\p{L}\\p{N}])`,
  `(?<![\\p{L}\\p{N}])all\\s+(?:the\\s+)?(?:${NUMBER_ANY})(?![\\p{L}\\p{N}])`,
  `(?<![\\p{L}\\p{N}])(?:what|who|which)\\s+(?:are|were)(?![\\p{L}\\p{N}])`,
  `(?<![\\p{L}\\p{N}])(?:the\\s+)?(?:${ATTRIBUTES})\\s+(?:of|for)(?![\\p{L}\\p{N}])`,
  `(?<![\\p{L}\\p{N}])(?:give|show|tell|get|provide|return|report|write|copy|note)\\s+(?:me\\s+|us\\s+)?(?:down\\s+)?(?:the\\s+|all\\s+)?(?:${ATTRIBUTES})(?![\\p{L}\\p{N}])`,
  `(?<![\\p{L}\\p{N}])how\\s+(?:many|much)\\s+[\\p{L}-]+\\s+(?:do|does|did|have|has|had)(?![\\p{L}\\p{N}])`,
  `(?<![\\p{L}\\p{N}])(?:which|the|top)\\s+(?:${NUMBER_ANY})\\s+(?:[\\p{L}-]+\\s+)?(?:most|least|[\\p{L}]+est|highest[\\s-]+[\\p{L}]+|lowest[\\s-]+[\\p{L}]+|best[\\s-]+[\\p{L}]+|top[\\s-]+rated|countries|teams|players|brands|results|items)(?![\\p{L}\\p{N}])`,
  `(?<![\\p{L}\\p{N}])(?:and|then)\\s+say\\s+(?:which|who)(?![\\p{L}\\p{N}])`,
  // A request to PRODUCE something of the N ("a table of", "an overview of", "a ranking of" ...) or to DO something to
  // each of them (sort, rank, order, translate, report, bookmark; "everything", "all of"): the members are asked, not
  // one value over them.
  `(?<![\\p{L}\\p{N}])(?:a|an|the|me|us)\\s+(?:[\\p{L}-]+\\s+)?(?:${CONTAINERS})\\s+of(?![\\p{L}\\p{N}])`,
  `(?:^|[.;:!?,(]\\s*|(?<![\\p{L}\\p{N}])(?:and|then|please)\\s+)(?:${ACTS_ON_EACH})(?![\\p{L}\\p{N}])`,
  `(?<![\\p{L}\\p{N}])(?:everything|all\\s+of)(?![\\p{L}\\p{N}])`,
  `(?<![\\p{L}\\p{N}])(?:the\\s+)?(?:${ATTRIBUTES_IN})\\s+in(?![\\p{L}\\p{N}])`,
  // An order asked over the N: "cheapest first", "from cheapest to most expensive", "sorted by lowest price".
  `(?<![\\p{L}\\p{N}])(?:most|least|[\\p{L}]+est|highest[\\s-]+[\\p{L}]+|lowest[\\s-]+[\\p{L}]+|best[\\s-]+[\\p{L}]+|newest|oldest)[\\s-]+first(?![\\p{L}\\p{N}])`,
  `(?<![\\p{L}\\p{N}])from\\s+(?:the\\s+)?(?:most\\s+|least\\s+)?(?:[\\p{L}]+est|highest|lowest|best|worst)(?![\\p{L}\\p{N}])[^.?!;]{0,40}?(?<![\\p{L}\\p{N}])to(?![\\p{L}\\p{N}])`,
  `(?<![\\p{L}\\p{N}])(?:sorted|ordered|ranked|sort|order|rank)\\s+(?:them\\s+|it\\s+)?by(?![\\p{L}\\p{N}])`,
].join('|'), 'iu');
const NEGATED = /(?<![\p{L}\p{N}])(?:not|never|no|without|exclude|excluding|except|outside|below|beyond|missing|dropped|fell|failed|[\p{L}]+n['’]t)(?![\p{L}\p{N}])\s+(?:\S+\s+){0,4}$/iu;
const PRETEND = /(?<![\p{L}\p{N}])(?:for\s+example|for\s+instance|e\.g\.|imagine|pretend|hypothetically|suppose)(?![\p{L}\p{N}])/iu;
const UNITS = 'seconds?|secs?|minutes?|mins?|hours?|hrs?|days?|weeks?|months?|years?|decades?|pages?|percent|percentile|stars?|points?|miles?|km|kilomet(?:er|re)s?|met(?:er|re)s?|yards?|feet|foot|ft|inches|dollars?|euros?|pounds?|usd|eur|gbp|ms|lines?|laps?|quarters?|halves|innings?|periods?|rounds?|sets?|paragraphs?|sentences?|words?|characters?|chapters?|verses?|bytes?|kb|mb|gb';
const NOT_A_SET_AFTER = new RegExp(`^(?:\\s*(?:%|['’′″"]|percent(?![\\p{L}])|per\\s+cent(?![\\p{L}]))|\\s*[\\u2010-\\u2014.,+-]\\s*\\d|\\s+(?:or|to|through|thru)\\s+(?:${NUMBER})(?![\\p{L}\\p{N}])|\\s+(?:[\\p{L}-]+\\s+)?(?:${UNITS})(?![\\p{L}])|[\\u2010-\\u2014-]\\p{L}|\\s+(?:most|least|[\\p{L}]+est)(?![\\p{L}]))`, 'iu');

const numberOf = word => (/^\d+$/u.test(word) ? Number(word) : NUMBERS[word.toLowerCase()] ?? null);
// A sentence ends at . ? ! ; or a line break (a dot inside a number or an abbreviation's letters does not end it).
function sentenceOf(text, start, end) {
  let from = 0;
  for (const m of text.slice(0, start).matchAll(/[.?!;](?=\s|$)|\n/gu)) from = m.index + m[0].length;
  const rest = text.slice(end).search(/[.?!;](?=\s|$)|\n/u);
  return { from, to: rest < 0 ? text.length : end + rest };
}

/** The counted fronts of a task's words that are sets: `[{ want, mode, span: { start, end }, words }]` (`mode`
 * top|first), in the order they stand. `span` is the front's own words ("top 20"), the span the counted-list cue
 * claims. `recordWords`: the compiler's own record nouns; "first N" is a set only when one of them follows N. */
export function compileReadScopes(text, { recordWords = [] } = {}) {
  if (typeof text !== 'string') throw new TypeError('text must be a string');
  const records = new Set((Array.isArray(recordWords) ? recordWords : []).map(word => `${word}`.toLowerCase()));
  const quotes = [...text.matchAll(QUOTE)].map(m => ({ start: m.index, end: m.index + m[0].length }));
  const blank = (from, spans) => spans.reduce((masked, q) => masked.slice(0, q.start) + ' '.repeat(q.end - q.start) + masked.slice(q.end), from);
  const fronts = [...text.matchAll(FRONT)].map(m => ({ start: m.index, end: m.index + m[0].length, number: m[2],
    mode: m[1].toLowerCase() === 'first' ? 'first' : 'top' }));
  // Any request for the members' own values, anywhere in the task (quotes and the fronts' own words aside): the base
  // reading stands for every front.
  const asked = blank(blank(text, quotes), fronts);
  if (VALUES.test(asked) || PRETEND.test(asked)) return [];
  const found = [];
  for (const { start, end, number, mode } of fronts) {
    if (quotes.some(q => start < q.end && q.start < end)) continue;
    const want = numberOf(number);
    if (!Number.isSafeInteger(want) || want < READ_SCOPE_MIN || want > READ_SCOPE_MAX) continue;
    const after = text.slice(end);
    if (mode === 'first') {
      // "first N" names records only with a record word after it ("first 10 results"); anything else ("first 9 holes",
      // "first 3 overs", "first 45'", "first five is …") keeps the base reading.
      const next = /^\s+([\p{L}]+)/u.exec(after)?.[1]?.toLowerCase();
      if (!next || !records.has(next)) continue;
    } else if (NOT_A_SET_AFTER.test(after)) continue;
    const { from, to } = sentenceOf(text, start, end);
    const sentence = text.slice(from, to), before = text.slice(from, start);
    if (NEGATED.test(before) || !CONTAINED.test(before) || !COUNTS.test(sentence)) continue;
    found.push({ want, mode, span: { start, end }, words: text.slice(start, end) });
  }
  return found;
}
