// UF24 picking (24 Oct 2026): the words a fast step types or finds, and the page words that answer a task, as
// CANDIDATES a chooser picks from — instead of a model writing them. Measured 24 Oct: 53 of 64 texts the agents typed,
// searched or found were the task's own words verbatim; the rest were task words with punctuation or page words. See
// fast-phrases.spec.md; golden vectors in tests/vectors/fast-phrases.vectors.json. Pure: JSON in, JSON out; no clock
// (today is passed in), no I/O, no site strings.

const MAX_PHRASES = 30;
const MAX_LINES = 60;
const MAX_PHRASE = 80;
const MAX_LINE = 160;
const MONTHS = ['january', 'february', 'march', 'april', 'may', 'june', 'july', 'august', 'september', 'october', 'november', 'december'];
const MONTH_OF = new Map(MONTHS.flatMap((m, k) => [[m, k + 1], [m.slice(0, 3), k + 1], ...(m.length > 4 ? [[m.slice(0, 4), k + 1]] : [])]));
// Lone words that name a part of any page, not a thing the task is about.
const GENERIC = new Set(['box', 'control', 'controls', 'page', 'pages', 'link', 'links', 'button', 'buttons', 'field', 'fields',
  'section', 'sections', 'list', 'lists', 'result', 'results', 'menu', 'tab', 'tabs', 'site', 'website', 'item', 'items', 'entry',
  'entries', 'row', 'rows', 'column', 'columns', 'table', 'value', 'values', 'option', 'options', 'number', 'name', 'title', 'text',
  'words', 'details', 'information', 'data', 'all', 'first', 'last', 'top', 'exact', 'exactly', 'shows', 'listed', 'default']);
// Words that join a proper name's parts ("List of chemical elements", "Bank of America", "Rio de Janeiro").
const JOINERS = new Set(['of', 'the', 'de', 'da', 'la', 'le', 'du', 'del', 'van', 'von', 'and', '&']);
// Month and weekday names are dates, not names (the date rule reads them).
const CALENDAR = new Set([...MONTHS, ...MONTHS.map(m => m.slice(0, 3)), 'sept', 'monday', 'tuesday', 'wednesday', 'thursday',
  'friday', 'saturday', 'sunday', 'mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun']);
// Capitalized words that open a sentence or an instruction and name nothing.
const OPENERS = new Set(['on', 'in', 'at', 'for', 'from', 'to', 'the', 'a', 'an', 'find', 'search', 'open', 'go', 'use', 'click',
  'select', 'set', 'sort', 'filter', 'report', 'what', 'which', 'who', 'when', 'where', 'how', 'show', 'list', 'read', 'start',
  'then', 'and', 'or', 'if', 'is', 'are', 'it', 'this', 'that', 'these', 'those', 'type', 'enter', 'choose', 'pick', 'navigate',
  'following', 'only', 'give', 'tell', 'return', 'answer', 'look', 'check', 'make', 'do', 'please', 'match', 'leave', 'change',
  'browse', 'visit', 'locate', 'identify', 'extract', 'output', 'note', 'analyze', 'analyse', 'display', 'summarize', 'summarise',
  'can', 'could', 'would', 'help', 'me', 'my', 'we', 'our', 'how', 'many', 'much', 'here', 'there', 'now', 'next', 'also']);

const clean = value => (typeof value === 'string' ? value : '').replace(/\s+/gu, ' ').trim();
const clip = (value, size) => {
  const text = clean(value);
  return Array.from(text).length <= size ? text : `${Array.from(text).slice(0, size - 1).join('').trimEnd()}…`;
};

// Trim the ends of a phrase: spaces and sentence punctuation, and a bracket only when it is unbalanced.
function trimEnds(phrase) {
  let text = clean(phrase).replace(/^[\s,.;:!?'"“”‘’]+|[\s,.;:!?'"“”‘’]+$/gu, '');
  const count = (re) => (text.match(re) ?? []).length;
  while (/^[([]/u.test(text) && count(/[([]/gu) > count(/[)\]]/gu)) text = text.slice(1).trim();
  while (/[)\]]$/u.test(text) && count(/[)\]]/gu) > count(/[([]/gu)) text = text.slice(0, -1).trim();
  return text;
}

function pushUnique(out, seen, phrase, size) {
  const text = trimEnds(phrase);
  if (!text || Array.from(text).length > size) return;
  const key = text.toLowerCase();
  if (seen.has(key)) return;
  seen.add(key);
  out.push(text);
}

// taskPhrases({task, conditions}) → the task's own phrases, most specific first: quoted spans, APC's task conditions
// (navigate's compiled `task` words), proper names (runs of capitalized words with their joiners), dates, amounts and
// numbers. At most 30, each at most 80 characters, case-insensitively unique.
export function taskPhrases({ task = '', conditions = [] } = {}) {
  const text = clean(task);
  const out = [], seen = new Set();
  for (const m of text.matchAll(/"([^"]{1,80})"|“([^”]{1,80})”|‘([^’]{1,80})’|(?<![\p{L}\p{N}])'([^']{1,80})'(?![\p{L}\p{N}])/gu)) {
    pushUnique(out, seen, m[1] ?? m[2] ?? m[3] ?? m[4], MAX_PHRASE);
  }
  for (const c of Array.isArray(conditions) ? conditions : []) {
    const words = c && typeof c === 'object' ? c.words ?? c.value ?? c.text : null;
    // A lone generic page word ("box", "control", "results") names nothing on the page.
    if (typeof words === 'string' && clean(words).length >= 2 && !GENERIC.has(clean(words).toLowerCase())) pushUnique(out, seen, words, MAX_PHRASE);
  }
  // Proper names: two or more capitalized words (joiners allowed inside), or one capitalized word that does not open a
  // sentence and is not an instruction word.
  const tokens = [...text.matchAll(/[\p{L}\p{N}]+(?:['’.&-][\p{L}\p{N}]+)*/gu)].map(m => ({ word: m[0], at: m.index }));
  const cap = t => /^\p{Lu}/u.test(t.word) && !CALENDAR.has(t.word.toLowerCase().replace(/\.$/u, ''));
  // Two tokens are in one name only when plain spaces separate them (no punctuation, no quote, no bracket).
  const spaced = (a, b) => /^ +$/u.test(text.slice(a.at + a.word.length, b.at));
  for (let i = 0; i < tokens.length; i++) {
    if (!cap(tokens[i]) || OPENERS.has(tokens[i].word.toLowerCase())) continue;
    let j = i;
    while (j + 1 < tokens.length && spaced(tokens[j], tokens[j + 1]) && (cap(tokens[j + 1])
      || (JOINERS.has(tokens[j + 1].word.toLowerCase()) && j + 2 < tokens.length && spaced(tokens[j + 1], tokens[j + 2]) && cap(tokens[j + 2])))) j++;
    const span = text.slice(tokens[i].at, tokens[j].at + tokens[j].word.length);
    const sentenceStart = i === 0 || /[.!?]\s*$/u.test(text.slice(0, tokens[i].at));
    if ((j > i || !sentenceStart) && Array.from(span).length >= 2) pushUnique(out, seen, span, MAX_PHRASE);
    i = j;
  }
  for (const m of text.matchAll(/\b(?:\d{4}-\d{2}-\d{2}|\d{1,2}\/\d{1,2}\/\d{2,4}|(?:jan|feb|mar|apr|may|jun|jul|aug|sep|sept|oct|nov|dec)[a-z]*\.? \d{1,2}(?:st|nd|rd|th)?(?:,? \d{4})?|\d{1,2}(?:st|nd|rd|th)? (?:jan|feb|mar|apr|may|jun|jul|aug|sep|sept|oct|nov|dec)[a-z]*\.?(?:,? \d{4})?)\b/giu)) {
    pushUnique(out, seen, m[0], MAX_PHRASE);
  }
  for (const m of text.matchAll(/(?:[$€£¥]\s?\d[\d,]*(?:\.\d+)?|\b\d[\d,]*(?:\.\d+)?\s?(?:%|usd|eur|gbp|km|mi|kg|lb|gb|mb)?\b)/giu)) {
    pushUnique(out, seen, m[0], MAX_PHRASE);
  }
  return out.slice(0, MAX_PHRASES);
}

// pageLines({state}) → the page's own words that could answer a task, for APC's finish: describe's facts (each value,
// then the whole "key: value"), the lines a find showed, then the read text's lines. At most 60, each ≤ 160 characters.
export function pageLines({ state = {} } = {}) {
  const out = [], seen = new Set();
  for (const fact of Array.isArray(state.facts) ? state.facts : []) {
    const at = typeof fact === 'string' ? fact.indexOf(': ') : -1;
    if (at > 0) pushUnique(out, seen, fact.slice(at + 2), MAX_LINE);
    pushUnique(out, seen, fact, MAX_LINE);
  }
  for (const source of [state.found, state.text]) {
    for (const line of (typeof source === 'string' ? source : '').split(/\n| \/ /u)) pushUnique(out, seen, line, MAX_LINE);
  }
  return out.slice(0, MAX_LINES);
}

function isoDate(y, m, d) {
  if (!(m >= 1 && m <= 12 && d >= 1 && d <= 31 && y >= 1000 && y <= 9999)) return null;
  const date = new Date(Date.UTC(y, m - 1, d));
  if (date.getUTCMonth() !== m - 1 || date.getUTCDate() !== d) return null;
  return `${y}-${String(m).padStart(2, '0')}-${String(d).padStart(2, '0')}`;
}

// dateOf({text, today}) → {y, m, d} from a date phrase, or null. No year: the next such day on or after `today`
// (YYYY-MM-DD). Slashed dates read month first (m/d/y), as a US site writes them.
export function dateOf({ text = '', today = null } = {}) {
  const t = clean(text).toLowerCase().replace(/(\d)(st|nd|rd|th)\b/gu, '$1').replace(/\.(?=\s)/gu, '');
  let y = null, m = null, d = null, mm;
  if ((mm = t.match(/^(\d{4})-(\d{2})-(\d{2})$/u))) [y, m, d] = [Number(mm[1]), Number(mm[2]), Number(mm[3])];
  else if ((mm = t.match(/^(\d{1,2})\/(\d{1,2})\/(\d{2,4})$/u))) [m, d, y] = [Number(mm[1]), Number(mm[2]), Number(mm[3].length === 2 ? `20${mm[3]}` : mm[3])];
  else if ((mm = t.match(/^([a-z]+) (\d{1,2})(?:,? (\d{4}))?$/u)) && MONTH_OF.has(mm[1])) [m, d, y] = [MONTH_OF.get(mm[1]), Number(mm[2]), mm[3] ? Number(mm[3]) : null];
  else if ((mm = t.match(/^(\d{1,2}) ([a-z]+)(?:,? (\d{4}))?$/u)) && MONTH_OF.has(mm[2])) [d, m, y] = [Number(mm[1]), MONTH_OF.get(mm[2]), mm[3] ? Number(mm[3]) : null];
  else return null;
  if (y === null) {
    const now = typeof today === 'string' && /^\d{4}-\d{2}-\d{2}$/u.test(today) ? today : null;
    if (!now) return null;
    y = Number(now.slice(0, 4));
    if (isoDate(y, m, d) && isoDate(y, m, d) < now) y += 1;
  }
  return isoDate(y, m, d) ? { y, m, d } : null;
}

// valueFor({phrase, field, today}) → the text to type into a field: a date phrase becomes YYYY-MM-DD for a date field
// (YYYY-MM for a month field); an amount loses its currency sign and thousands commas for a number field; anything else
// is the phrase as the task says it. A phrase that does not fit the field's kind is null (the step hands over).
export function valueFor({ phrase = '', field = {}, today = null } = {}) {
  const text = clean(phrase);
  const kind = String(field?.type ?? '').toLowerCase();
  if (!text) return null;
  if (kind === 'date' || kind === 'month') {
    const date = dateOf({ text, today });
    if (!date) return null;
    const iso = isoDate(date.y, date.m, date.d);
    return kind === 'month' ? iso.slice(0, 7) : iso;
  }
  if (kind === 'number') {
    const number = text.replace(/^[$€£¥]\s?/u, '').replace(/,(?=\d{3}\b)/gu, '').replace(/\s?(?:%|usd|eur|gbp)$/iu, '');
    return /^-?\d+(?:\.\d+)?$/u.test(number) ? number : null;
  }
  return text;
}

// ULTRALIST28 (28 Oct 2026, FC-0180; fix 1 the same day): the count of values APC's finish will demand, the direction a
// task ranks its values in, and those values from the list APC read.
const COUNT_WORDS = Object.freeze({ one: 1, two: 2, three: 3, four: 4, five: 5, six: 6, seven: 7, eight: 8, nine: 9, ten: 10,
  eleven: 11, twelve: 12, thirteen: 13, fourteen: 14, fifteen: 15, sixteen: 16, seventeen: 17, eighteen: 18, nineteen: 19,
  twenty: 20 });
const COUNT_KINDS = new Set(['listCount', 'answer-count']);

// listCountOf({conditions}) → the count APC's finish will demand (2 to 20), or null: navigate's compiled `task`
// conditions, the first firm `listCount` or `answer-count` whose count is 2 to 20 — the selection the owner makes at
// finish. Navigate's conditions say their words, not their count (id, kind, words, strength): the count is the first
// number the compiler's own span holds ("first three", "five articles", "twenty one hotels" → 20, "3"), as the compiler
// counted it; a `want` beside them is taken as it is. The task's words are never read here.
export function listCountOf({ conditions = [] } = {}) {
  for (const condition of Array.isArray(conditions) ? conditions : []) {
    if (!condition || typeof condition !== 'object' || !COUNT_KINDS.has(condition.kind) || condition.strength !== 'firm') continue;
    const numbers = (String(condition.words ?? '').toLowerCase().match(/\d+|\p{L}+/gu) ?? [])
      .map(word => (/^\d+$/u.test(word) ? Number(word) : COUNT_WORDS[word] ?? null)).filter(n => n !== null);
    const want = Number.isSafeInteger(condition.want) ? condition.want : numbers[0] ?? null;
    if (Number.isSafeInteger(want) && want >= 2 && want <= 20) return want;
  }
  return null;
}

// The words that rank a task's values by a number, and the order they ask for.
const ASCENDING = new Set(['cheapest', 'lowest', 'least', 'fewest', 'smallest', 'shortest', 'earliest']);
const DESCENDING = new Set(['priciest', 'highest', 'most', 'largest', 'biggest', 'longest', 'latest', 'newest']);
// Words ending in -est that rank nothing.
const NOT_SUPERLATIVE = new Set(['interest', 'forest', 'request', 'test', 'guest', 'west', 'nest', 'rest', 'chest', 'contest',
  'suggest', 'protest', 'harvest', 'honest', 'modest', 'digest', 'manifest', 'quest', 'conquest', 'invest', 'arrest', 'pest',
  'vest', 'zest', 'crest', 'priest', 'midwest', 'northwest', 'southwest', 'earnest', 'tempest', 'inquest', 'bequest', 'behest',
  'attest', 'detest', 'infest', 'ingest', 'divest', 'unrest']);
const pluralWord = word => /^\p{L}{3,}s$/u.test(word) && !/(?:ss|us|is)$/u.test(word);

// taskRanking({task}) → the order the task ranks its values in: 'asc' (cheapest, lowest, least, fewest, smallest,
// shortest, earliest), 'desc' (most expensive, priciest, highest, most, largest, biggest, longest, latest, newest,
// top-rated, best-rated), 'none' (a superlative with no numeric meaning — "best", "most popular", "oldest" — or both
// orders at once), or null (no ranking). "at least", "at most", "at the latest/earliest" bound, they do not rank.
export function taskRanking({ task = '' } = {}) {
  const words = clean(task).toLowerCase().match(/[\p{L}\p{N}]+/gu) ?? [];
  const found = new Set();
  for (let k = 0; k < words.length; k++) {
    const word = words[k], next = words[k + 1] ?? null;
    if (['least', 'most'].includes(word) && words[k - 1] === 'at') continue;
    if (['latest', 'earliest'].includes(word) && words[k - 1] === 'the' && words[k - 2] === 'at') continue;
    if (['top', 'best'].includes(word) && next === 'rated') { found.add('desc'); k++; continue; }
    if (['least', 'most'].includes(word)) {
      // "most expensive", "the most votes", "the most": a number; "most popular", "most recent": none.
      if (next === null || next === 'expensive' || pluralWord(next)) found.add(word === 'most' ? 'desc' : 'asc');
      else found.add('none');
      if (next === 'expensive') k++;
      continue;
    }
    if (ASCENDING.has(word)) found.add('asc');
    else if (DESCENDING.has(word)) found.add('desc');
    else if (['best', 'worst'].includes(word) || (/^[a-z]{3,}est$/u.test(word) && !NOT_SUPERLATIVE.has(word))) found.add('none');
  }
  if (found.has('none') || (found.has('asc') && found.has('desc'))) return 'none';
  return found.has('asc') ? 'asc' : found.has('desc') ? 'desc' : null;
}

// Two values are the same value: the same words (case, width and spaces aside), or one the page cut short ("A Light in
// the ...") that begins the other.
const valueKey = value => clean(String(value ?? '').normalize('NFKC')).toLowerCase();
function sameValue(a, b) {
  const [x, y] = [valueKey(a), valueKey(b)];
  if (!x || !y) return false;
  if (x === y) return true;
  const stem = v => (/(?:\.\.\.|…)$/u.test(v) ? v.replace(/\s*(?:\.\.\.|…)$/u, '') : null);
  const [sx, sy] = [stem(x), stem(y)];
  return (sx !== null && Array.from(sx).length >= 4 && y.startsWith(sx)) || (sy !== null && Array.from(sy).length >= 4 && x.startsWith(sy));
}
// A pick the page's lines cut short with no mark (a read's line loses its trailing "..."): at least 12 characters that
// begin the item's value and end where one of its words ends.
const MIN_CUT = 12;
function cutOf(pick, value) {
  const [x, y] = [valueKey(pick), valueKey(value)];
  if (Array.from(x).length < MIN_CUT || y.length <= x.length || !y.startsWith(x)) return false;
  return !/[\p{L}\p{N}]/u.test(Array.from(y.slice(x.length))[0]) || !/[\p{L}\p{N}]/u.test(Array.from(x).at(-1));
}
// The parts of an extracted item that are values a task may list, the item's own name first.
const ITEM_PARTS = ['title', 'price', 'date', 'text'];
const NOT_VALUE_PARTS = new Set(['href', 'image', 'markers', 'ref', 'key', 'region']);

// listValues({extract, values, want, order}) → {values, part, of} | null: the values a task asks for (`want` of them),
// from the list APC's extract read — the part of each item (its title, price, …; a table's column) that holds the
// answer's own values among the list's first `want` items; the first `want` items' values of that part in the page's
// order (fewer when the list holds fewer: `of` says how many items it holds). null — nothing is guessed — when the
// answer's values are not among them, or when one of those items has no value for the part. A task that ranks
// (taskRanking) never comes here: the drive does not fill it.
export function listValues({ extract = null, values = [], want = 0 } = {}) {
  if (!extract || typeof extract !== 'object' || extract.ok === false || !Number.isSafeInteger(want) || want < 2) return null;
  const given = (Array.isArray(values) ? values : [values]).filter(v => typeof v === 'string' && clean(v));
  if (!given.length) return null;
  const parts = [];
  if (Array.isArray(extract.items) && extract.items.length) {
    const items = extract.items.filter(item => item && typeof item === 'object');
    const names = [];
    for (const item of items) {
      for (const [name, value] of Object.entries(item)) if (typeof value === 'string' && !NOT_VALUE_PARTS.has(name) && !names.includes(name)) names.push(name);
    }
    names.sort((a, b) => (ITEM_PARTS.includes(a) ? ITEM_PARTS.indexOf(a) : ITEM_PARTS.length) - (ITEM_PARTS.includes(b) ? ITEM_PARTS.indexOf(b) : ITEM_PARTS.length));
    for (const name of names) parts.push({ part: name, cells: items.map(item => (typeof item[name] === 'string' ? clean(item[name]) : '')) });
  } else if (Array.isArray(extract.rows) && extract.rows.length) {
    const rows = extract.rows.filter(Array.isArray);
    const width = Math.max(0, ...rows.map(row => row.length));
    for (let c = 0; c < width; c++) {
      const name = Array.isArray(extract.columns) && typeof extract.columns[c] === 'string' ? extract.columns[c] : String(c);
      parts.push({ part: name, cells: rows.map(row => (typeof row[c] === 'string' ? clean(row[c]) : '')) });
    }
  }
  for (const { part, cells } of parts) {
    // A part that says the same for every item ("In stock") tells no item from another: it holds no list of answers.
    const said = cells.filter(Boolean);
    if (said.length >= 2 && said.every(cell => valueKey(cell) === valueKey(said[0]))) continue;
    const front = cells.slice(0, want);
    // Each answer value: an item among the first `want` that says it (or a cut of it), else the one item of the whole
    // part whose value it begins (a title the page's lines cut short), when that item is among the first `want`.
    const itemOf = value => {
      const same = front.findIndex(cell => sameValue(cell, value));
      if (same >= 0) return same;
      const cut = cells.flatMap((cell, k) => (cutOf(value, cell) ? [k] : []));
      return cut.length === 1 && cut[0] < front.length ? cut[0] : -1;
    };
    if (!given.every(value => itemOf(value) >= 0)) continue;
    // The first `want` items, each with a value for the part.
    if (front.some(cell => !cell)) return null;
    return { values: front.map(cell => clip(cell, 400)), part, of: cells.length };
  }
  return null;
}

export const LIMITS = Object.freeze({ MAX_PHRASES, MAX_LINES, MAX_PHRASE, MAX_LINE });

