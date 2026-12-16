// Record ranges: the pure rules behind `extract … where: { field: { min, max } }` and `sort` on dates (15 Oct 2026,
// the completion frontier: a named recency or date condition the page's own filters cannot apply is applied to the
// records APC read, and recency orders them by their dates, not their letters).
//
// Spec. Plain JSON in and out; no clock (a distance back, "3 days ago", needs `now` in the input), no randomness, no
// I/O. One entry, recordRange({ op, … }); the ops:
//   read    { text, now?, order? }                          → { read: true, iso, from, to, precision, yearless?, candidates? } | { read: false }
//   filter  { records, field?, min?, max?, now?, order? }   → { records, field, mode, kept, dropped, missing, unread, coarse, yearless }
//   sort    { records, field, most?, now?, order? }         → { records, field, mode, read, unread }
//   field   { records, mode?, now?, order? }                 → { field } (the field whose values read best in `mode`, else null)
// A date is read from a page's words: ISO (2026-10-12, a time or zone after it allowed), a month by name beside its
// day ("Oct 12, 2026", "12 October 2026"; "October 12" takes its year from `now`, the year before when that day is
// still ahead of `now`), numbers in one order ("10/12/2026": the order `order` says, else the order the numbers
// settle, else the order the other values of the same field settle, else month first; a point between the numbers
// means day first; a year of two figures is never guessed), a month and a year ("Oct 2026"), a year alone ("2024"),
// and a distance back from `now` ("3 days ago", "an hour ago", "yesterday", "just now"). A month or a year alone (four
// figures once a label and punctuation are dropped: "© 2024", "Year: 2024", not a sentence) is a
// span (from … to): a record whose span overlaps the bounds is kept, and counted coarse. Bounds are ISO days, or
// numbers when every bound given reads as a number and none as a day. A number is the first number in the words
// ("$1,234.50" is 1234.5). A record whose field is empty is missing; one whose words read as neither is unread; a
// filter drops both and a sort puts both last, in their order. `field` null: the field whose values read best (dates
// in date mode, numbers in number mode); none reads → { error: 'no_field' }. Text rules are JavaScript's under /u.
// The spec is record-range.spec.md beside this file; golden vectors: tests/vectors/record-range.vectors.json.

const MONTHS = Object.freeze({ january: 1, jan: 1, february: 2, feb: 2, march: 3, mar: 3, april: 4, apr: 4, may: 5, june: 6, jun: 6,
  july: 7, jul: 7, august: 8, aug: 8, september: 9, sep: 9, sept: 9, october: 10, oct: 10, november: 11, nov: 11, december: 12, dec: 12 });
const SMALL = Object.freeze({ a: 1, an: 1, one: 1, two: 2, three: 3, four: 4, five: 5, six: 6, seven: 7, eight: 8, nine: 9, ten: 10,
  eleven: 11, twelve: 12 });
const UNITS = Object.freeze({ s: 'second', sec: 'second', second: 'second', min: 'minute', minute: 'minute', h: 'hour', hr: 'hour',
  hour: 'hour', d: 'day', day: 'day', w: 'week', wk: 'week', week: 'week', mo: 'month', month: 'month', y: 'year', yr: 'year', year: 'year' });
const DAY_MS = 86_400_000;
const two = number => `${number}`.padStart(2, '0');
const isoOf = (y, m, d) => `${y}-${two(m)}-${two(d)}`;
const ISO_DAY = /^(\d{4})-(\d{2})-(\d{2})$/u;

// A civil day that exists, as ISO, else null.
function valid(y, m, d) {
  if (!(Number.isSafeInteger(y) && y >= 1900 && y <= 2199 && m >= 1 && m <= 12 && d >= 1 && d <= 31)) return null;
  const date = new Date(Date.UTC(y, m - 1, d));
  return date.getUTCFullYear() === y && date.getUTCMonth() === m - 1 && date.getUTCDate() === d ? isoOf(y, m, d) : null;
}
const lastDay = (y, m) => new Date(Date.UTC(y, m, 0)).getUTCDate();
const isoDay = text => { const m = ISO_DAY.exec(`${text ?? ''}`); return m ? valid(+m[1], +m[2], +m[3]) : null; };
const parts = iso => iso.split('-').map(Number);
function shiftDays(iso, days) {
  const [y, m, d] = parts(iso);
  const date = new Date(Date.UTC(y, m - 1, d) + days * DAY_MS);
  return valid(date.getUTCFullYear(), date.getUTCMonth() + 1, date.getUTCDate());
}
function shiftMonths(iso, months) {
  const [y, m, d] = parts(iso);
  const total = y * 12 + (m - 1) + months;
  const [year, month] = [Math.floor(total / 12), total - Math.floor(total / 12) * 12 + 1];
  return valid(year, month, Math.min(d, lastDay(year, month)));
}
// `now` as a day and, when it carries a time, as milliseconds.
function clock(now) {
  const text = `${now ?? ''}`.trim();
  const day = isoDay(text.slice(0, 10));
  if (!day) return null;
  const ms = /^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}/u.test(text) ? Date.parse(text.replace(' ', 'T')) : NaN;
  return { day, ms: Number.isFinite(ms) ? ms : null };
}
const day = iso => ({ read: true, iso, from: iso, to: iso, precision: 'day' });
const span = (from, to, precision) => ({ read: true, iso: from, from, to, precision });

// Two numbers and a year, in the order that settles them, else the order asked, else the order of the separator.
function ordered(a, b, year, { order, dayFirst }) {
  if (a > 12 && b <= 12) return valid(year, b, a);
  if (b > 12 && a <= 12) return valid(year, a, b);
  if (a === b) return valid(year, a, b);
  if (order === 'dmy') return valid(year, b, a);
  if (order === 'mdy') return valid(year, a, b);
  return dayFirst ? valid(year, b, a) : valid(year, a, b);
}
const NUMERIC = /(?<![\d.])(\d{1,2})([-/.])(\d{1,2})\2(\d{4}|\d{2})(?!\d)/u;
const YEAR_FIRST = /(?<!\d)(\d{4})([-/.])(\d{1,2})\2(\d{1,2})(?!\d)/u;
const RELATIVE = /(?<![a-z])(\d{1,5}|a|an|one|two|three|four|five|six|seven|eight|nine|ten|eleven|twelve)\s*(seconds?|secs?|s|minutes?|mins?|min|hours?|hrs?|h|days?|d|weeks?|wks?|w|months?|mo|years?|yrs?|y)\.?\s+ago(?![a-z])/u;

// The order a field's other values settle: a value whose numbers can be read only one way.
function settledOrder(values) {
  for (const value of values) {
    const found = NUMERIC.exec(`${value ?? ''}`.normalize('NFKC'));
    if (!found) continue;
    const [a, b] = [Number(found[1]), Number(found[3])];
    if (a > 12 && a <= 31 && b >= 1 && b <= 12) return 'dmy';
    if (b > 12 && b <= 31 && a >= 1 && a <= 12) return 'mdy';
  }
  return null;
}

export function readDate(text, { now = null, order = null } = {}) {
  const value = `${text ?? ''}`.normalize('NFKC').toLowerCase().replace(/\s+/gu, ' ').trim();
  if (value.length === 0 || value.length > 200) return { read: false };
  const today = clock(now);
  let match = YEAR_FIRST.exec(value);
  if (match) { const iso = valid(+match[1], +match[3], +match[4]); return iso ? day(iso) : { read: false }; }
  match = RELATIVE.exec(value);
  if (match) {
    if (!today) return { read: false };
    const amount = SMALL[match[1]] ?? Number(match[1]);
    const unit = UNITS[match[2].replace(/s$/u, '')] ?? UNITS[match[2]];
    if (!unit) return { read: false };
    if (['second', 'minute', 'hour'].includes(unit)) {
      const ms = amount * (unit === 'second' ? 1000 : unit === 'minute' ? 60_000 : 3_600_000);
      if (today.ms === null) return day(unit === 'hour' ? shiftDays(today.day, -Math.floor(amount / 24)) : today.day);
      const then = new Date(today.ms - ms);
      return day(valid(then.getUTCFullYear(), then.getUTCMonth() + 1, then.getUTCDate()));
    }
    const iso = unit === 'day' ? shiftDays(today.day, -amount) : unit === 'week' ? shiftDays(today.day, -7 * amount)
      : shiftMonths(today.day, -amount * (unit === 'year' ? 12 : 1));
    return iso ? day(iso) : { read: false };
  }
  // "today", "now", "yesterday": the whole value, or after a posting verb ("Posted today"); "Shop now" and
  // "Today's Deals" say no date.
  const POSTED = String.raw`(?:(?:posted|published|updated|added|listed|edited|modified|created|last updated)\s*:?\s*)?`;
  if (new RegExp(`^${POSTED}(?:just now|moments? ago|today|now)$`, 'u').test(value) && today) return day(today.day);
  if (new RegExp(`^${POSTED}yesterday$`, 'u').test(value) && today) return day(shiftDays(today.day, -1));
  match = NUMERIC.exec(value);
  if (match) {
    if (match[4].length === 2) return { read: false };
    const iso = ordered(Number(match[1]), Number(match[3]), Number(match[4]), { order, dayFirst: match[2] === '.' });
    return iso ? day(iso) : { read: false };
  }
  // A month by name: its day beside it (after it, else before it), its year after the day, else anywhere.
  const words = value.replace(/(\d)(?:st|nd|rd|th)\b/gu, '$1').split(/[^a-z0-9]+/u).filter(Boolean);
  const at = words.findIndex(word => Object.hasOwn(MONTHS, word));
  if (at >= 0) {
    const month = MONTHS[words[at]];
    const dayWord = word => /^\d{1,2}$/u.test(word ?? '') && Number(word) >= 1 && Number(word) <= 31;
    const yearWord = word => /^(?:19|20|21)\d{2}$/u.test(word ?? '');
    const skip = new Set(['the', 'of']);
    let dayAt = -1;
    for (let index = at + 1; index < words.length && index <= at + 2; index += 1) {
      if (dayWord(words[index])) { dayAt = index; break; }
      if (!skip.has(words[index])) break;
    }
    if (dayAt < 0) {
      for (let index = at - 1; index >= 0 && index >= at - 2; index -= 1) {
        if (dayWord(words[index])) { dayAt = index; break; }
        if (!skip.has(words[index])) break;
      }
    }
    const yearAt = [...words.keys()].find(index => index > Math.max(at, dayAt) && index <= Math.max(at, dayAt) + 3 && yearWord(words[index]))
      ?? [...words.keys()].find(index => yearWord(words[index]));
    if (dayAt < 0) {
      if (yearAt === undefined) return { read: false };
      const year = Number(words[yearAt]);
      return valid(year, month, 1) ? span(isoOf(year, month, 1), isoOf(year, month, lastDay(year, month)), 'month') : { read: false };
    }
    if (yearAt !== undefined) { const iso = valid(Number(words[yearAt]), month, Number(words[dayAt])); return iso ? day(iso) : { read: false }; }
    // No year said ("Mon, Oct 20"): last year's, this year's and next year's day are its candidates; the one
    // nearest to `now` is its day, and a bound picks among the candidates (filter).
    if (!today) return { read: false };
    const year = Number(today.day.slice(0, 4));
    const candidates = [year - 1, year, year + 1].map(y => valid(y, month, Number(words[dayAt]))).filter(Boolean);
    if (candidates.length === 0) return { read: false };
    const distance = iso => Math.abs(Date.UTC(...parts(iso).map((n, i) => (i === 1 ? n - 1 : n))) - Date.UTC(...parts(today.day).map((n, i) => (i === 1 ? n - 1 : n))));
    const nearest = [...candidates].sort((a, b) => distance(a) - distance(b))[0];
    return { ...day(nearest), yearless: true, candidates };
  }
  // A year alone: the words, less a label ("year", "yr", "published", "copyright", "©") and punctuation, are four
  // figures ("2024", "© 2024", "Year: 2024"); a sentence holding a year ("The 1984 problem") says no date.
  const bare = value.replace(/\b(?:year|yr|published|copyright|in)\b|[©()[\]{}:;.,\s-]/gu, '');
  match = /^((?:19|20|21)\d{2})$/u.exec(bare);
  if (match) { const year = Number(match[1]); return span(isoOf(year, 1, 1), isoOf(year, 12, 31), 'year'); }
  return { read: false };
}

export function readNumber(text) {
  const match = /-?\d[\d,]*(?:\.\d+)?/u.exec(`${text ?? ''}`.normalize('NFKC').replace(/\s/gu, ''));
  if (!match) return null;
  const number = Number(match[0].replace(/,/gu, ''));
  return Number.isFinite(number) ? number : null;
}

const missing = value => value === undefined || value === null || `${value}`.trim() === '';
const plainRecords = records => Array.isArray(records) && records.every(record => record !== null && typeof record === 'object' && !Array.isArray(record));
const numberBound = value => typeof value === 'number' ? (Number.isFinite(value) ? value : null) : typeof value === 'string' && /^\s*-?\d[\d,]*(?:\.\d+)?\s*$/u.test(value) ? readNumber(value) : null;

// The field whose values read best in `mode`, with the share that read.
function bestField(records, mode, now, order) {
  const keys = [...new Set(records.flatMap(record => Object.keys(record)))];
  let best = null;
  for (const key of keys) {
    const values = records.map(record => record[key]).filter(value => !missing(value));
    if (values.length === 0) continue;
    const settled = order ?? settledOrder(values);
    // A number candidate is not a day or a month said in words ("2 days ago", "Oct 1, 2026"); a year alone still is.
    const read = values.filter(value => (mode === 'date' ? readDate(value, { now, order: settled }).read
      : readNumber(value) !== null && !['day', 'month'].includes(readDate(value, { now, order: settled }).precision))).length;
    if (read > 0 && (best === null || read / values.length > best.share)) best = { key, share: read / values.length };
  }
  return best && best.share >= 0.5 ? best.key : null;
}

function filter({ records, field = null, min = null, max = null, now = null, order = null }) {
  if (!plainRecords(records)) return { error: 'records_not_objects' };
  if (min === null && max === null) return { error: 'no_bounds' };
  const bounds = [min, max].filter(value => value !== null && value !== undefined);
  const mode = bounds.every(value => isoDay(value)) ? 'date' : bounds.every(value => numberBound(value) !== null) ? 'number' : null;
  if (mode === null) return { error: 'bounds_unread' };
  const key = typeof field === 'string' && field.length > 0 ? field : bestField(records, mode, now, order);
  if (key === null) return { error: 'no_field' };
  const low = mode === 'date' ? isoDay(min) : numberBound(min);
  const high = mode === 'date' ? isoDay(max) : numberBound(max);
  const settled = order ?? (mode === 'date' ? settledOrder(records.map(record => record[key])) : null);
  const counts = { kept: 0, dropped: 0, missing: 0, unread: 0, coarse: 0, yearless: 0 };
  const kept = records.filter(record => {
    const value = record[key];
    if (missing(value)) { counts.missing += 1; counts.dropped += 1; return false; }
    let within;
    if (mode === 'date') {
      const read = readDate(value, { now, order: settled });
      if (!read.read) { counts.unread += 1; counts.dropped += 1; return false; }
      if (read.yearless) {
        // A day without its year: kept when a candidate year is inside the bound; several inside is coarse.
        counts.yearless += 1;
        const inside = read.candidates.filter(iso => (low === null || iso >= low) && (high === null || iso <= high));
        within = inside.length > 0;
        if (inside.length > 1) counts.coarse += 1;
      } else {
        within = (low === null || read.to >= low) && (high === null || read.from <= high);
        if (within && read.precision !== 'day') counts.coarse += 1;
      }
    } else {
      const number = readNumber(value);
      if (number === null) { counts.unread += 1; counts.dropped += 1; return false; }
      within = (low === null || number >= low) && (high === null || number <= high);
    }
    if (within) counts.kept += 1; else counts.dropped += 1;
    return within;
  });
  return { records: kept, field: key, mode, ...counts };
}

function sort({ records, field, most = false, now = null, order = null }) {
  if (!plainRecords(records)) return { error: 'records_not_objects' };
  if (typeof field !== 'string' || field.length === 0) return { error: 'no_field' };
  const values = records.map(record => record[field]).filter(value => !missing(value));
  const settled = order ?? settledOrder(values);
  const dates = values.map(value => readDate(value, { now, order: settled }));
  const fine = dates.filter(read => read.read && read.precision !== 'year').length;
  const anyRead = dates.filter(read => read.read).length;
  // Dates when the values are dates: half of them finer than a year, or every one of them a date.
  const mode = values.length > 0 && (fine * 2 >= values.length || anyRead === values.length) ? 'date' : 'words';
  if (mode !== 'date') return { records, field, mode, read: 0, unread: values.length };
  const keyed = records.map((record, index) => ({ record, index, read: missing(record[field]) ? { read: false } : readDate(record[field], { now, order: settled }) }));
  // Ties keep their order on the page, whichever way the sort runs.
  const dated = keyed.filter(entry => entry.read.read).sort((a, b) => {
    const byDate = a.read.from < b.read.from ? -1 : a.read.from > b.read.from ? 1 : 0;
    return byDate !== 0 ? byDate * (most ? -1 : 1) : a.index - b.index;
  });
  const rest = keyed.filter(entry => !entry.read.read);
  return { records: [...dated, ...rest].map(entry => entry.record), field, mode, read: dated.length, unread: rest.length };
}

export function recordRange(input) {
  if (input === null || typeof input !== 'object' || Array.isArray(input)) return { error: 'unknown_op' };
  switch (input.op) {
    case 'read': return readDate(input.text, { now: input.now ?? null, order: input.order ?? null });
    case 'filter': return filter(input);
    case 'sort': return sort(input);
    case 'field': return plainRecords(input.records) ? { field: bestField(input.records, input.mode === 'number' ? 'number' : 'date', input.now ?? null, input.order ?? null) } : { error: 'records_not_objects' };
    default: return { error: 'unknown_op' };
  }
}
