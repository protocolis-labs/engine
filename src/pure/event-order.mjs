// Pure "next N events" date-order rules (#14, 17 Oct 2026, DR-154's redesign; see event-order.spec.md beside this
// file). A task that asks for the next N events compiles a sort by start time that no finish can check; a list that is
// not in date order (a featured event first, a list grouped by series) then gives an answer read off its top that is
// not the earliest N. The owner keeps the records of the page's own last `extract` (no new read) and, after an accepted
// finish, asks `decide` whether the answers are CERTAINLY not the earliest N by their start days. Only then does the
// reply carry the hint {"op":"extract","sort":"date"}: never a refusal, and any uncertain reading adds nothing.
//
// No I/O, no globals, no clock: the owner passes its clock as `now`. One entry, eventOrder({ op, … }), plain JSON in
// and out; the golden vectors in tests/vectors/event-order.vectors.json are the contract any implementation must pass
// (JS today; Rust → WebAssembly later). The ops:
//   start   { date, parts?, now }                        → { day, why }
//   decide  { sort, now, answers, records, sorted? }      → { certain, upcoming, inOrder, skipped, earliest, days, next, why }
import { readDate } from './record-range.mjs';

const MONTHS = Object.freeze({ january: 1, jan: 1, february: 2, feb: 2, march: 3, mar: 3, april: 4, apr: 4, may: 5, june: 6,
  jun: 6, july: 7, jul: 7, august: 8, aug: 8, september: 9, sep: 9, sept: 9, october: 10, oct: 10, november: 11, nov: 11,
  december: 12, dec: 12 });
const WEEKDAYS = Object.freeze({ sunday: 0, sun: 0, monday: 1, mon: 1, tuesday: 2, tue: 2, tues: 2, wednesday: 3, wed: 3,
  weds: 3, thursday: 4, thu: 4, thur: 4, thurs: 4, friday: 5, fri: 5, saturday: 6, sat: 6 });
// Words a date's own run may hold besides its day, month, year, weekday and clock.
const FILLERS = new Set(['the', 'of', 'on', 'at', 'and', 'starts', 'starting', 'begins', 'from']);
const TO_WORDS = new Set(['to', 'until', 'till', 'through', 'thru']);
const ZONES = new Set(['utc', 'gmt', 'est', 'edt', 'cst', 'cdt', 'mst', 'mdt', 'pst', 'pdt', 'cet', 'cest', 'bst', 'ist', 'jst',
  'aest', 'aedt', 'et', 'ct', 'pt', 'mt', 'eet', 'eest', 'wet', 'west', 'local', 'time']);
const DAY_MS = 86_400_000;
// A day said without its year reads forward: its one candidate from yesterday (a page's day may lag the clock's) to
// half a year ahead, where the forward reading is also the nearest one; any other day without its year is unread.
const BACK_DAYS = 1;
const AHEAD_DAYS = 182;
const RANGE_MAX_DAYS = 366;
const ANSWERS_MAX = 20;
const RECORDS_MAX = 200;
const SORTS = new Set(['start time']);

const plain = value => value !== null && typeof value === 'object' && !Array.isArray(value);
// An ISO day (the readings' answers), as against a reason there is none.
const isDay = value => typeof value === 'string' && /^\d{4}-\d{2}-\d{2}$/u.test(value);
const two = n => `${n}`.padStart(2, '0');
function valid(y, m, d) {
  if (!(Number.isSafeInteger(y) && y >= 1900 && y <= 2199 && m >= 1 && m <= 12 && d >= 1 && d <= 31)) return null;
  const date = new Date(Date.UTC(y, m - 1, d));
  return date.getUTCFullYear() === y && date.getUTCMonth() === m - 1 && date.getUTCDate() === d ? `${y}-${two(m)}-${two(d)}` : null;
}
const msOf = iso => Date.UTC(Number(iso.slice(0, 4)), Number(iso.slice(5, 7)) - 1, Number(iso.slice(8, 10)));
const daysBetween = (a, b) => Math.round((msOf(b) - msOf(a)) / DAY_MS);
const weekdayOf = iso => new Date(msOf(iso)).getUTCDay();
// The clock's day (the first ten characters of an ISO date or date-time).
function todayOf(now) {
  const match = /^(\d{4})-(\d{2})-(\d{2})(?:$|[T ])/u.exec(typeof now === 'string' ? now.trim() : '');
  return match ? valid(Number(match[1]), Number(match[2]), Number(match[3])) : null;
}
// Words compared: NFKC, every dash one en dash, lower case, spaces collapsed.
const words = text => `${text ?? ''}`.normalize('NFKC').replace(/[\u2010-\u2015\u2212]/gu, '\u2013').toLowerCase()
  .replace(/\s+/gu, ' ').trim();
const answerKey = text => words(text).replace(/\s*(?:\u2026|\.\.\.)$/u, '');

// The words as tokens, each with its place: an ISO day, numbers in one order, a clock, a month, a weekday, a year, a
// day, a dash, a "to" word, a filler, a separator, or any other word.
const TOKEN = new RegExp([
  String.raw`(?<iso>\d{4}-\d{2}-\d{2})(?:t\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:z|[+-]\d{2}:?\d{2})?)?`,
  String.raw`(?<num>\d{1,2}(?<numSep>[/.-])\d{1,2}\k<numSep>\d{2,4})(?!\d)`,
  String.raw`(?<clock>\d{1,2}(?::\d{2}){1,2}\s*(?:[ap]\.?m\.?)?|\d{1,2}\s*[ap]\.?m\.?)(?![a-z\d])`,
  String.raw`(?<number>\d+)(?:st|nd|rd|th)?(?![a-z\d])`,
  String.raw`(?<word>[a-z]+)\.?`,
  String.raw`(?<dash>\u2013|-)`,
  String.raw`(?<sep>[\u00b7|;()\[\]/])`,
  String.raw`(?<comma>[,@])`,
  String.raw`(?<other>\S)`,
].join('|'), 'gu');
function tokens(text) {
  const out = [];
  for (const match of text.matchAll(TOKEN)) {
    const g = match.groups;
    const at = { start: match.index, end: match.index + match[0].length };
    if (g.iso) out.push({ kind: 'iso', value: g.iso, ...at });
    else if (g.num) out.push({ kind: 'num', value: g.num, ...at });
    else if (g.clock) out.push({ kind: 'clock', ...at });
    else if (g.number) {
      const n = Number(g.number);
      out.push(g.number.length === 4 && n >= 1900 && n <= 2199 ? { kind: 'year', value: n, ...at }
        : g.number.length <= 2 && n >= 1 && n <= 31 ? { kind: 'day', value: n, ...at } : { kind: 'other', ...at });
    } else if (g.word) {
      const w = g.word;
      out.push(Object.hasOwn(MONTHS, w) ? { kind: 'month', value: MONTHS[w], ...at }
        : Object.hasOwn(WEEKDAYS, w) ? { kind: 'weekday', value: WEEKDAYS[w], ...at }
          : TO_WORDS.has(w) ? { kind: 'to', ...at }
            : ZONES.has(w) ? { kind: 'clock', ...at }
              : FILLERS.has(w) ? { kind: 'filler', ...at } : { kind: 'other', ...at });
    } else if (g.dash) out.push({ kind: 'dash', ...at });
    else if (g.sep) out.push({ kind: 'sep', ...at });
    else if (g.comma) out.push({ kind: 'comma', ...at });
    else out.push({ kind: 'other', ...at });
  }
  return out;
}
const DATEISH = new Set(['iso', 'num', 'month', 'weekday', 'year', 'day', 'clock', 'comma', 'filler']);
const connector = token => token?.kind === 'dash' || token?.kind === 'to';

// One run of date tokens as a date's parts; null when a part is said twice or a token is not a date's.
function partsOf(run) {
  const parts = { iso: null, num: null, month: null, day: null, year: null, weekday: null };
  let said = 0;
  for (const token of run) {
    if (token.kind === 'clock' || token.kind === 'comma' || token.kind === 'filler') continue;
    if (!Object.hasOwn(parts, token.kind) || parts[token.kind] !== null) return null;
    parts[token.kind] = token.value;
    said += 1;
  }
  if (said === 0) return null;
  if ((parts.iso !== null || parts.num !== null) && (parts.month !== null || parts.day !== null || parts.year !== null
    || (parts.iso !== null && parts.num !== null))) return null;
  return parts;
}
// A whole day from numbers alone (ISO, or day and month in one order the numbers settle); else a reason.
function numericDay(parts) {
  if (parts.iso !== null) return valid(Number(parts.iso.slice(0, 4)), Number(parts.iso.slice(5, 7)), Number(parts.iso.slice(8, 10))) ?? 'unread';
  const match = /^(\d{1,2})[/.-](\d{1,2})[/.-](\d{2,4})$/u.exec(parts.num);
  if (!match || match[3].length !== 4) return 'unread';
  const [a, b] = [Number(match[1]), Number(match[2])];
  if (a <= 12 && b <= 12 && a !== b) return 'either_way';
  const read = readDate(parts.num);
  return read.read === true && read.precision === 'day' ? read.iso : 'unread';
}
// A day said without its year: its one candidate year in the forward window.
function forward(month, day, today) {
  const year = Number(today.slice(0, 4));
  const inside = [year - 1, year, year + 1].map(y => valid(y, month, day))
    .filter(iso => iso !== null && daysBetween(today, iso) >= -BACK_DAYS && daysBetween(today, iso) <= AHEAD_DAYS);
  return inside.length === 1 ? inside[0] : null;
}
const weekdayHolds = (parts, iso) => parts.weekday === null || weekdayOf(iso) === parts.weekday;

// One single day's parts as its ISO day, else a reason.
function singleDay(parts, today) {
  if (parts.iso !== null || parts.num !== null) {
    const day = numericDay(parts);
    return isDay(day) && !weekdayHolds(parts, day) ? 'weekday' : day;
  }
  if (parts.month === null || parts.day === null) return 'coarse';
  const day = parts.year !== null ? valid(parts.year, parts.month, parts.day) : forward(parts.month, parts.day, today);
  if (day === null) return parts.year !== null ? 'unread' : 'far';
  return weekdayHolds(parts, day) ? day : 'weekday';
}
// A range's start day from its two ends' parts (the start may borrow the end's month and year, the end the start's
// month), else a reason. `dayFirst`: the end's first token is its day ("19 – 27 October 2026").
function rangeStart(start, end, today, { dayFirst }) {
  const whole = parts => parts.iso !== null || parts.num !== null;
  if (whole(start) || whole(end)) {
    if (!whole(start) || !whole(end)) return 'range_unread';
    const [a, b] = [numericDay(start), numericDay(end)];
    if (!isDay(a)) return a;
    if (!isDay(b)) return b;
    return a <= b && daysBetween(a, b) <= RANGE_MAX_DAYS && weekdayHolds(start, a) ? a : 'range_unread';
  }
  if (start.day === null || end.day === null) return 'range_unread';
  // A bare day before the dash borrows the end's month only when the end says its day first ("19 – 27 October").
  if (start.month === null && (end.month === null || !dayFirst)) return 'range_unread';
  const startMonth = start.month ?? end.month;
  const endMonth = end.month ?? startMonth;
  let startDay, endDay;
  if (end.year !== null || start.year !== null) {
    const endYear = end.year ?? (start.year + (endMonth < startMonth ? 1 : 0));
    const startYear = start.year ?? (endYear - (startMonth > endMonth ? 1 : 0));
    startDay = valid(startYear, startMonth, start.day);
    endDay = valid(endYear, endMonth, end.day);
    if (startDay === null || endDay === null) return 'range_unread';
  } else {
    // No year at either end: the end reads forward; the start is that end's latest such day on or before it.
    endDay = forward(endMonth, end.day, today);
    if (endDay === null) return 'far';
    const endYear = Number(endDay.slice(0, 4));
    startDay = valid(endYear - (startMonth > endMonth ? 1 : 0), startMonth, start.day);
    if (startDay === null) return 'range_unread';
  }
  if (startDay > endDay || daysBetween(startDay, endDay) > RANGE_MAX_DAYS) return 'range_unread';
  return weekdayHolds(start, startDay) ? startDay : 'weekday';
}
// The run of date tokens that ends just before `index` (backwards), and the one that starts at `index`. A range's
// start begins at its weekday, month, day or whole date, never at a year or a clock ("Summit 2026 21 – 22 October").
function runBefore(list, index) {
  let at = index;
  while (at > 0 && DATEISH.has(list[at - 1].kind)) at -= 1;
  while (at < index && !['weekday', 'month', 'day', 'iso', 'num'].includes(list[at].kind)) at += 1;
  return list.slice(at, index);
}
function runFrom(list, index) {
  let at = index;
  while (at < list.length && DATEISH.has(list[at].kind)) at += 1;
  return list.slice(index, at);
}
const said = run => run.some(token => !['clock', 'comma', 'filler'].includes(token.kind));
const clocks = run => run.some(token => token.kind === 'clock') && !said(run);
// The first place `value` stands in `text` with no letter or digit glued to either end; -1 when none.
function wholeAt(text, value) {
  for (let at = text.indexOf(value); at >= 0; at = text.indexOf(value, at + 1)) {
    if (!/[\p{L}\p{N}]/u.test(text[at - 1] ?? '') && !/[\p{L}\p{N}]/u.test(text[at + value.length] ?? '')) return at;
  }
  return -1;
}

/** The start day one record's date words name, read for an upcoming event: a single day, or a range's start day. */
function startDay({ date, parts = [], now }) {
  const today = todayOf(now);
  if (today === null) return { day: null, why: 'bad_now' };
  const value = words(date);
  if (value.length === 0 || value.length > 200) return { day: null, why: 'no_date' };
  // Where the date stands: the first of the record's other words that holds it whole (at word edges), else the date alone.
  const placed = (Array.isArray(parts) ? parts : []).filter(part => typeof part === 'string').map(words)
    .filter(part => part.length <= 400).map(part => ({ part, at: wholeAt(part, value) })).find(entry => entry.at >= 0);
  const context = placed?.part ?? value;
  const at = placed?.at ?? 0;
  const list = tokens(context);
  const inside = list.map((token, index) => ({ token, index })).filter(({ token }) => token.start >= at && token.end <= at + value.length);
  if (inside.length === 0) return { day: null, why: 'unread' };
  const [first, last] = [inside[0].index, inside.at(-1).index];
  const own = list.slice(first, last + 1);
  if (own.some(token => !DATEISH.has(token.kind) && !connector(token))) return { day: null, why: 'unread' };
  const resolve = (startRun, endRun, dayFirst) => {
    const [s, e] = [partsOf(startRun), partsOf(endRun)];
    if (s === null || e === null) return { day: null, why: 'range_unread' };
    const day = rangeStart(s, e, today, { dayFirst });
    return isDay(day) ? { day, why: 'range' } : { day: null, why: day };
  };
  // A dash or a "to" word inside the date's own words: its two ends ("22 Oct. – 23 Oct."), or one day's two clock
  // times ("11 Nov. 1:30am UTC – 4am UTC").
  let dayRun = own;
  const join = own.findIndex(connector);
  if (join >= 0) {
    const endRun = own.slice(join + 1);
    if (endRun.some(connector)) return { day: null, why: 'range_unread' };
    if (said(endRun)) return resolve(own.slice(0, join), endRun, endRun[0]?.kind === 'day');
    if (!clocks(endRun)) return { day: null, why: 'range_unread' };
    dayRun = own.slice(0, join);
  } else if (connector(list[first - 1]) && said(runBefore(list, first - 1))) {
    // The date's words are a range's end: a dash or a "to" word just before, a date's words before that
    // ("18 – 24 October 2026"). (A dash after a word that says no date — "Workshop - Oct 19" — joins no range.)
    return resolve(runBefore(list, first - 1), own, own[0]?.kind === 'day');
  } else if (connector(list[first - 1]) && (DATEISH.has(list[first - 2]?.kind) || list[first - 1].kind === 'to')) {
    // (Date words before the dash that name no start, or a "to" word: an end with no start read.)
    return { day: null, why: 'range_unread' };
  } else if (connector(list[last + 1])) {
    // The date's words are a range's start: a dash or a "to" word just after, a date's words after that ("Oct 19 –
    // 21, 2026"); clock times alone after it are one day's hours ("Mon, Oct 19 9:30am to 7pm EDT").
    const endRun = runFrom(list, last + 2);
    if (said(endRun)) return resolve(own, endRun, endRun[0]?.kind === 'day');
    if (!clocks(endRun) && list[last + 1].kind === 'to') return { day: null, why: 'range_unread' };
  }
  const single = partsOf(dayRun);
  if (single === null) return { day: null, why: 'unread' };
  const day = singleDay(single, today);
  return isDay(day) ? { day, why: 'day' } : { day: null, why: day };
}

// The record words a date may stand in: its text parts (joined by " · " in an extract record) and its title.
const recordParts = record => [...(typeof record.text === 'string' ? record.text.split(' \u00b7 ') : []),
  ...(typeof record.title === 'string' ? [record.title] : [])];
const recordDay = (record, now) => (typeof record.date === 'string' ? startDay({ date: record.date, parts: recordParts(record), now })
  : { day: null, why: 'no_date' });

// The records one answer names: the records whose title is the answer, else the one title the answer begins with
// (followed by more words after a non-letter: "Lantern Walk — 14 March").
function named(answer, records) {
  const key = answerKey(answer);
  if (key.length === 0) return [];
  const exact = records.filter(entry => entry.key === key);
  if (exact.length > 0) return exact;
  const prefixed = records.filter(entry => entry.key.length >= 4 && key.length > entry.key.length && key.startsWith(entry.key)
    && /^[^\p{L}\p{N}]/u.test(key.slice(entry.key.length)));
  return new Set(prefixed.map(entry => entry.key)).size === 1 ? prefixed : [];
}

function decide(input) {
  if (typeof input.sort !== 'string' || !SORTS.has(words(input.sort))) return { error: 'bad_sort' };
  const today = todayOf(input.now);
  if (today === null) return { error: 'bad_now' };
  if (!Array.isArray(input.answers) || input.answers.length < 1 || input.answers.length > ANSWERS_MAX
    || !input.answers.every(answer => typeof answer === 'string')) return { error: 'bad_answers' };
  if (!Array.isArray(input.records) || !input.records.every(plain)) return { error: 'bad_records' };
  const records = input.records.slice(0, RECORDS_MAX).map((record, index) => ({ index,
    key: typeof record.title === 'string' ? answerKey(record.title) : '', title: typeof record.title === 'string' ? record.title : null,
    ...recordDay(record, input.now) }));
  const none = (why, days) => ({ certain: false, upcoming: null, inOrder: null, skipped: null, earliest: null, days, next: null, why });
  // Each answer's start day: the one day of the records it names (one record, or several that say the same day).
  const matched = input.answers.map(answer => named(answer, records));
  const days = matched.map(entries => {
    const heard = new Set(entries.map(entry => entry.day));
    return entries.length > 0 && heard.size === 1 && entries[0].day !== null ? entries[0].day : null;
  });
  if (matched.some(entries => entries.length === 0)) return none('unmatched', days);
  if (days.some(day => day === null)) return none('unread_day', days);
  // An answer before the clock's day may be over (a page's day may lag the clock's): no list of upcoming events.
  const upcoming = days.every(day => daysBetween(today, day) >= 0);
  if (!upcoming) return { ...none('past', days), certain: true, upcoming: false };
  const inOrder = days.every((day, at) => at === 0 || days[at - 1] <= day);
  // A record the answers do not name, certainly upcoming (after the clock's day: an event on that day may be over, or
  // already be yesterday where the page is) and before the latest answer: the answers are not the earliest.
  const latest = [...days].sort().at(-1);
  const answered = new Set(matched.flat().map(entry => entry.key));
  const skippedEntry = records.filter(entry => !answered.has(entry.key) && entry.key.length > 0 && entry.day !== null
    && daysBetween(today, entry.day) >= 1 && entry.day < latest)
    .sort((a, b) => (a.day < b.day ? -1 : a.day > b.day ? 1 : a.index - b.index))[0] ?? null;
  const skipped = skippedEntry ? { title: skippedEntry.title, day: skippedEntry.day } : null;
  const earliest = inOrder && skipped === null;
  const why = earliest ? 'earliest' : input.sorted === true ? 'sorted' : !inOrder ? 'out_of_order' : 'skipped';
  return { certain: true, upcoming: true, inOrder, skipped, earliest, days,
    next: earliest || input.sorted === true ? null : { op: 'extract', sort: 'date' }, why };
}

/** One entry, plain JSON in and out (event-order.spec.md is the written spec; tests/vectors/event-order.vectors.json
 * the golden contract). */
export function eventOrder(input) {
  if (!plain(input) || typeof input.op !== 'string') return { error: 'bad_input' };
  if (input.op === 'start') {
    if (typeof input.date !== 'string') return { day: null, why: 'no_date' };
    return startDay({ date: input.date, parts: Array.isArray(input.parts) ? input.parts : [], now: input.now });
  }
  if (input.op === 'decide') return decide(input);
  return { error: 'bad_op' };
}
