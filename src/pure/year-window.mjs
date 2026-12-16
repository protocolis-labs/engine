// Year windows in a task's words (16 Oct 2026, frontier-six #11): "released in 2022", "published between 2019 and
// 2021", "2019 films" name a range of years the results must fall in, as "the 1990s" already does (the decade rule).
//
// Spec. Plain JSON in and out; no clock, no randomness, no I/O. One entry, yearWindow({ op, … }):
//   scan  { text } → { windows: [{ start, end, min?, max?, form }] }
// Forms, case-insensitive, years 1900–2199:
//   'in'       a publishing verb, then "in" / "during" (optionally "the year"), then a year: min = max = the year;
//   'between'  a publishing verb, then "between Y1 and Y2" / "from Y1 to Y2" / "from Y1 through Y2" / "Y1–Y2": min Y1,
//              max Y2 (Y1 ≤ Y2, else nothing);
//   'after'    a publishing verb, then "after Y" (min Y + 1) or "since Y" / "in or after Y" (min Y);
//   'before'   a publishing verb, then "before Y" / "prior to Y" (max Y − 1) or "until Y" / "in or before Y" (max Y);
//   'noun'     a year, then a work noun ("2019 films", "2022 albums"): min = max = the year.
// Publishing verbs: released, published, issued, premiered, aired, debuted, launched, founded, established, filed,
// posted, written, recorded, produced, made, built, manufactured, dated, uploaded, created. Work nouns: films, movies,
// albums, songs, singles, books, novels, papers, articles, games, records, episodes, editions, shows, series (singular
// or plural). A year that only follows a name ("Windows 2000", "Oscars 2023") is no window; a work noun after a year that
// follows a capitalized name mid-sentence ("Find Windows 2000 games") is a product, not a window. The span covers the verb
// (or the year and the noun) through the last year. Which spans another rule or a quotation already holds is the
// caller's to judge. The spec is year-window.spec.md beside this file; golden vectors: tests/vectors/year-window.vectors.json.

const VERBS = 'released|published|issued|premiered|aired|debuted|launched|founded|established|filed|posted|written|recorded|produced|made|built|manufactured|dated|uploaded|created';
const NOUNS = 'films?|movies?|albums?|songs?|singles?|books?|novels?|papers?|articles?|games?|records?|episodes?|editions?|shows?|series';
const YEAR = '((?:19|20|21)\\d{2})';
const PATTERNS = [
  ['between', new RegExp(`\\b(?:${VERBS})\\s+(?:(?:between\\s+${YEAR}\\s+and\\s+${YEAR})|(?:from\\s+${YEAR}\\s+(?:to|through|until|till)\\s+${YEAR})|(?:in\\s+)?${YEAR}\\s*[-–—]\\s*${YEAR})\\b`, 'giu')],
  ['in', new RegExp(`\\b(?:${VERBS})\\s+(?:in|during)\\s+(?:the\\s+year\\s+)?${YEAR}\\b`, 'giu')],
  ['after', new RegExp(`\\b(?:${VERBS})\\s+(after|since|in\\s+or\\s+after)\\s+${YEAR}\\b`, 'giu')],
  ['before', new RegExp(`\\b(?:${VERBS})\\s+(before|prior\\s+to|until|in\\s+or\\s+before)\\s+${YEAR}\\b`, 'giu')],
  // (A name before the year is no matter: "Windows 2000 drivers" holds no work noun; a figure before it is a number.)
  ['noun', new RegExp(`(?<![\\p{N}.,-])\\b${YEAR}\\s+(?:${NOUNS})\\b`, 'giu')],
];
const overlap = (a, b) => a.start < b.end && b.start < a.end;

function scan(text) {
  const value = typeof text === 'string' ? text : '';
  const windows = [];
  for (const [form, pattern] of PATTERNS) {
    for (const m of value.matchAll(pattern)) {
      const span = { start: m.index, end: m.index + m[0].length };
      if (windows.some(w => overlap(w, span))) continue;
      let window = null;
      if (form === 'between') {
        const years = m.slice(1).filter(Boolean).map(Number);
        if (years.length === 2 && years[0] <= years[1]) window = { min: years[0], max: years[1] };
      } else if (form === 'noun') {
        // A capitalized name right before the year names a product or an event ("Windows 2000 games", "Oscars 2023
        // films"), unless that word opens the sentence ("Find 2019 films").
        const name = /(\p{Lu}[\p{L}\p{N}]*)\s+$/u.exec(value.slice(0, m.index));
        const opens = name !== null && /(?:^|[.!?:;]\s*)$/u.test(value.slice(0, name.index));
        if (name === null || opens) window = { min: Number(m[1]), max: Number(m[1]) };
      } else if (form === 'in') {
        window = { min: Number(m[1]), max: Number(m[1]) };
      } else if (form === 'after') {
        const year = Number(m[2]);
        window = /^after$/iu.test(m[1]) ? { min: year + 1 } : { min: year };
      } else if (form === 'before') {
        const year = Number(m[2]);
        window = /^(?:before|prior\s+to)$/iu.test(m[1].replace(/\s+/gu, ' ')) ? { max: year - 1 } : { max: year };
      }
      if (window) windows.push({ ...span, ...window, form });
    }
  }
  return { windows: windows.sort((a, b) => a.start - b.start) };
}

export function yearWindow(input) {
  if (input === null || typeof input !== 'object' || Array.isArray(input)) return { error: 'unknown_op' };
  if (input.op === 'scan') return scan(input.text);
  return { error: 'unknown_op' };
}
